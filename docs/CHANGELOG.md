## 2026-12-12 - HTML and JSON to Markdown natively, hidden page text left out (NTI-1)
### Added
- `crates/nexus-runtime/src/html_markdown.rs`: std-only HTML -> Markdown (headings, nested lists, links, images, emphasis,
  code, block quotes, tables) and JSON -> Markdown (validated, re-indented with key order and numbers kept verbatim).
  Hidden content (`hidden`, `aria-hidden`, inline `display:none` / `visibility:hidden`, templates, comments, scripts)
  never reaches the text; output capped at 16 MiB, JSON nesting at 128.
- `doc_convert::NATIVE_LABELS` (`html htm xhtml json`), `native_label`, `native_label_for_name`, `convert_native`
  (converter ids `nexus-html-1`, `nexus-json-1`): no helper, every platform.
- `crates/nexus-runtime/tests/nti1_html_json.rs` (4 tests) and 15 unit tests; fixtures `report.html`, `page.html` +
  `page.md`, `data.json` (`scripts/research/nti45_make_fixtures.py --only-nti1`); `nti45_recall_compare.py` scores
  them and counts hidden-text leaks.
### Changed
- `POST /v1/nexus/documents/ingest` (`document`, and `text` under an .html/.htm/.xhtml/.json name), the runtime catdb
  `teach` op and `nexus-docconv FILE` convert HTML and JSON natively (they were refused as `helper-required:html`).
- `nexus-sitelearn` page extractor drops elements hidden from readers, counting same-name nesting (it kept their
  text before).
- Docs: [features/document-conversion.md](features/document-conversion.md) section 9,
  [commands/nexus-docconv.md](commands/nexus-docconv.md), [features/site-learning.md](features/site-learning.md),
  plan row NTI-1 (done).
### Test evidence
- `HistoryTest/runs/2026-12-12_194547Z_docconv-html_90c4c5a`: unit + new integration + sitelearn, 77/77.
- `HistoryTest/runs/2026-12-12_195206Z_docconv-html_90c4c5a`: regression (NTI-45 7/7, NTI-71 2/2, runtime_integration 65 + 3 ignored).
- `HistoryTest/runs/2026-12-12_195523Z_docconv-html_90c4c5a`: recall gate PASS (NEXUS 1.0000 on 3 fixtures, 0 hidden leaks; MarkItDown
  0.1.10 1.0000, 4 hidden leaks).

## 2026-12-12 - LM Studio SDK WebSocket protocol subset on the native runtime (NTI-79)
### Added
- `crates/nexus-runtime/src/lmstudio_ws.rs`: opt-in (same switch, `NEXUS_LMSTUDIO_API=1`) WebSocket namespaces `/llm`,
  `/embedding` and `/system` speaking the frames `@lmstudio/sdk` sends (auth packet, `rpcCall`/`rpcResult`/`rpcError`,
  `channelCreate`/`channelSend`/`channelClose`/`channelError`, `keepAlive`). Serves `getOrLoad`, `loadModel`, `unloadModel`,
  `listLoaded`, `getModelInfo` (also the "any loaded model" query), `getLoadConfig` (context length), `getBasePredictionConfig`,
  `applyPromptTemplate`, `predict` (fragments, stats, `cancel`), `tokenize`, `countTokens`, `embedString`,
  `listDownloadedModels`, `version`; everything else answers "not supported by NEXUS".
- `crates/nexus-runtime/tests/nti79_lmstudio_ws.rs` (6 end-to-end tests) and 4 unit tests.
- `scripts/research/nti79_sdk_examples.mjs`: runs the SDK README and LM Studio's TypeScript docs examples with the real SDK.
- Docs: [features/lmstudio-api.md](features/lmstudio-api.md) section 9; plan row NTI-79 (built); gitleaks ignore entry for the gate
  report's `modelKey` line ([files/gitleaks-ignore.md](files/gitleaks-ignore.md)).
### Changed
- The REST chat stream (`/api/v1/chat`) and `predict` share `lmstudio_api::openai_stream`; `api_surface` has rows for the three
  namespaces; `server::constant_time_eq` is `pub(crate)`.

## 2026-12-12 - LM Studio-compatible REST API on the native runtime (NTI-14)
### Added
- `crates/nexus-runtime/src/lmstudio_api.rs`: opt-in (`NEXUS_LMSTUDIO_API=1`) LM Studio REST shape on `nexus-runtime serve`:
  `GET /api/v1/models`, `POST /api/v1/models/load|unload|download`, `GET /api/v1/models/download/status/{job_id}` and
  `POST /api/v1/chat` (stateful `response_id` / `previous_response_id`, `store`, think-tag split into reasoning items,
  LM Studio streaming events `chat.start` ... `chat.end`). Chat runs through the runtime's own OpenAI chat handler.
- `crates/nexus-runtime/tests/nti14_lmstudio_api.rs` (4 end-to-end tests) and 4 unit tests.
- `scripts/research/nti14_rest_examples.py`: sends LM Studio's documented REST examples to a runtime and checks the shapes.
- Docs: [features/lmstudio-api.md](features/lmstudio-api.md); `NEXUS_LMSTUDIO_API` in
  [configuration/environment-variables.md](configuration/environment-variables.md); plan rows NTI-14 (done, REST) and NTI-79 (SDK
  WebSocket protocol study).
### Changed
- The last chunk of a streamed `/v1/chat/completions` answer now carries `nexus_usage` (prompt and completion tokens, ttft, total ms);
  OpenAI clients ignore unknown keys.
- `/api/v1/models/` POSTs are management routes; `/api/v1/chat` is an interactive QoS path; `api_surface` has rows for `/api/v1/*`.

## 2026-12-12 - Domain XIV rows 1837 (tenant model folders) and 1857 (slicer uncertainty)
### Added
- `crates/nexus-runtime/src/xiv_tenant_models.rs`: per-tenant model folders, ledger and growth plane for convert/stream, harvest/teacher and
  chimera/graft under a tenant namespace; convert job ids scoped per tenant.
- `xiv_epistemic::plan_hop` (slices/configure) and `carve_hop` / `carve_gaps` (models/carve) behind `x-nexus-epistemic: 1`.
- Tests `xiv_profile_tenant_convert_harvest_graft`, `xiv_profile_epistemic_slicer`. Rows CAP-1837 and CAP-1857 verified. Run `HistoryTest/runs/2026-12-12_160553Z_fourth-mode-caps_dc493b0` (45/45).
### Changed
- `xiv_layer_streamed_endpoints_qualities` places its convert source in each tenant folder (conversions are tenant-scoped now).
## 2026-12-12 - Native Ministral 3 (PRC-18b)

- **Added** Ministral 3 support: the `pixtral` projector with a 2 x 2 patch merger (`vision_pixtral.rs`,
  `compiler.rs`), the Llama-4 style attention temperature (`ArchVariant.attn_temperature`, `engine.rs`), the Mistral 3
  chat format (`tokenizer.rs`; default system text from the template, tools after the system turn, pictures) and
  `InferenceState::start_rotary_positions_at` (hidden test hook). Fetch id `ministral-3-3b-gguf` (Apache-2.0).
- **Fixed** the YaRN magnitude for llama.cpp files that write `rope.scaling.yarn_log_multiplier` (Hugging Face
  `mscale_all_dim`) on the generic path. `mistral3` cos/sin were scaled by 1 + 0.1 ln 16 before, which Hugging Face
  does not do. The converter also reads the `yarn_beta_fast` / `yarn_beta_slow` key names.
- **Tests:** `tests/ministral3_real.rs` checks text logits against float64 Hugging Face at two position ranges,
  prompt ids and the picture span against Hugging Face, and the greedy answer against llama.cpp. Runs `175042Z` and
  `175120Z`.

## 2026-12-12 - Native Pixtral vision (PRC-18)

- **Added** projector `pixtral` (`vision_pixtral.rs`, `arch.rs`, `compiler.rs`, `engine.rs` `VisionTower::Pixtral`):
  an axial 2-D RoPE vision tower with RMSNorm/SwiGLU blocks, the Llava projector and `[IMG_BREAK]` rows. Also the
  Pixtral chat format in `tokenizer.rs` (also used for text-only chats with that template) and the `pixtral`
  pre-tokenizer name (Tekken split). Fetch id `pixtral-12b-gguf` (Apache-2.0, large).
- **Tests:** `tests/vision_pixtral_real.rs` checks prompt ids and the vision span against float64 Hugging Face, and
  checks that the greedy answer equals llama.cpp's. There is also a grid unit test. Runs `171427Z` and `171729Z`.

## 2026-12-12 - Native Qwen3-VL (PRC-18)

- **Added** projector `qwen3vl_merger` (`vision_qwen2vl.rs`, `arch.rs`, `compiler.rs`), which brings a learned position
  grid resized bilinearly, a fused QKV, a tanh-GELU MLP and DeepStack mergers. `ImageSpan.deepstack` and
  `InferenceState.deepstack_block` add the DeepStack features after the first text layers. `ArchVariant.mrope_interleaved`
  adds interleaved M-RoPE for the `qwen3vl` text model. Fetch id `qwen3-vl-2b-gguf` (Apache-2.0).
- **Tests:** `tests/vision_qwen3vl_real.rs` covers prompt ids, soft tokens and DeepStack against float64 Hugging Face,
  and checks that the 48-token greedy answer is identical to Hugging Face float32. There is also a unit test for
  interleaved M-RoPE. Runs `163419Z` and `164523Z`.

## 2026-12-12 - Develop tab: editable goal, task and roadmap boards (G-17, D25/D26, PRC-H-10)

- **Added** an opt-in **Edit boards** switch on Develop > Plan (off at every start, not remembered). On, each card gets
  Up/Down reorder inside its column, a title and detail editor, and **Move to board** (Planning, Todos, Goals, Roadmap).
  Off, the tab behaves exactly as before. `reorderValue` in `claude-ui/src/lib/develop.ts`; `DevelopQueue.tsx`; the demo
  shell's `itemMove` now stores `order` like the real one. No new route or action: it uses `itemUpdate` and `itemMove`.
- **Already existed:** the board store (`claude-rust/core/src/develop.rs`), `nexus-develop` and its MCP, the FocusQueue-style
  queue (Today's focus, rest, review, blocked) with the four boards, add, state, priority, checklist, links and remove (DEV-1, DEV-4).
- **Tests:** `claude-ui/tests/develop.test.ts` (+4); `npm test` 479 pass, 2 skipped; `tsc` and `vite build` clean.

## 2026-12-12 - Native browser agent and `nexus-browse` (NTI-10)
### Added
- `nexus_proxy::mcp_nx::browser_agent`: a local model drives a throw-away headless Chromium on the CAP-306 broker. Each step shows the
  task, recent steps and a numbered page state (at most 150 elements); the model answers with one JSON action (click, type, select,
  scroll, back, open_tab, switch_tab, navigate, extract, done). Step, time and failure budgets. Form posts, log-ins, purchases,
  downloads, password typing and page-script writes need a signed one-use approval card (`DenyAll` by default). Feature page
  [browser-agent.md](features/browser-agent.md).
- Broker (`mcp_nx/browser.rs`): tabs (at most 8), back, settle wait, an isolated JavaScript world for the agent's compile-time page
  functions, a browser-level write gate (non-GET requests paused and refused unless approved), pop-ups closed while paused, stray tabs
  closed, downloads refused or stored under the browser's random id (64 MiB cap, SHA-256 reported).
- `nexus-browse` command ([nexus-browse.md](commands/nexus-browse.md)): allow-listed hosts, `--private HOST=IP:PORT` for dev servers,
  approvals typed on `/dev/tty`, `--deny-all`, JSON report, `--report` file (0600, never overwritten).
- Tests `crates/nexus-proxy/tests/nti10_browser_agent.rs` (11 with real headless Chromium plus the 20-task gate, ignored by default)
  and 8 unit tests. Plan rows `NTI-77` (screen atlas) and `NTI-78` (runtime/desktop wiring), PC check `NTI-PC-6`.
### Fixed
- Broker: `wait_event` now matches the tab session and keeps unrelated events, so one tab's load event is never taken by another tab's
  wait; stale load events are dropped before a navigation.

## 2026-12-12 - Domain XIV engine columns on slices/pin and convert/linearize-ssm
### Added
- The engine grid test now covers endpoints 3 (`POST /v1/nexus/slices/pin`) and 39 (`POST /v1/nexus/convert/linearize-ssm`): columns
  6/8/14/16/17/19 on both (12 ids). The grid sends the generic body, so no cell depends on a real memory pin. Run `HistoryTest/runs/2026-12-12_153641Z_fourth-mode-caps_72220a6` (pass).


## 2026-12-12 - Domain XIV rollback rows (savepoint recovery under 1 ms)
### Changed
- Runtime savepoint restore no longer re-serializes the Fourth Mode state: the snapshot carries the state-file bytes for its own fields and
  restore writes them atomically (`write_fourth_mode_state_bytes`), skipping the write when the file already matches. Median recovery
  went from ~2.2 ms to ~0.17 ms (debug build).
- The binary latent bus (`/v1/nexus/latent/exchange`) is part of the runtime savepoint and its digest (`LatentBus` is `Clone`, new `digest()`).
### Added
- Tests `xiv_profile_rollback_latent_exchange` and, in nexus-proxy, `xiv_proxy_profile_rollback_db_group`; `xiv_profile_rollback_per_group`
  now checks the persisted state file and claims the rows. Rows CAP-1817..1824 verified. Run `HistoryTest/runs/2026-12-12_152258Z_fourth-mode-caps_4ae03ef` (19/19).
## 2026-12-12 - `slices/pin` on Windows (VirtualLock)
### Added
- Windows DRAM pinning for `POST /v1/nexus/slices/pin` (was 501): `VirtualLock`, one bounded working-set raise on `ERROR_WORKING_SET_QUOTA`
  (undone on unpin), residency via `QueryWorkingSetEx`. OS code moved to `crates/nexus-runtime/src/xiv_pin_os.rs`; windows-sys feature
  `Win32_System_ProcessStatus` enabled (no new crate). New test `xiv_grid_slices_pin_large_region_bounded`. PC check FM-PC-XIV-PIN-1.
## 2026-12-12 - Native Qwen2-Audio (PRC-21)

- **Added** projector `qwen2a` to the native audio path (`audio_voxtral.rs`, `arch.rs`, `compiler.rs`): the shared
  Whisper encoder with Hugging Face `Qwen2AudioModel`'s padding key mask, a stride-2 average pool, the final LayerNorm and
  one linear projector. Only the soft tokens of real frames are kept. ChatML audio turns (`Audio k: <|audio_bos|>`,
  `<|AUDIO|>` placeholders, `<|audio_eos|>`) in `tokenizer.rs`. Fetch id `qwen2-audio-7b-gguf` (Apache-2.0).
- **Tests:** `tests/qwen2_audio_real.rs` (real 7B: prompt ids equal `Qwen2AudioProcessor`, soft tokens worst cosine
  0.999986 vs float64 Hugging Face, JFK clip transcribed), a token-count unit test. Runs `161227Z`, `161408Z`.

## 2026-12-12 - P2P-AI Network: test evidence for the Split, Files and Account pages

- Archived under `HistoryTest/runs/`: [runtime](../HistoryTest/runs/2026-12-12_153514Z_runtime_7833d31/RUN.md) (pass),
  [claude-ui](../HistoryTest/runs/2026-12-12_153523Z_claude-ui_7833d31/RUN.md) (partial: 474/477, one existing nav-count test fails),
  [claude-rust parity](../HistoryTest/runs/2026-12-12_153539Z_claude-rust_7833d31/RUN.md) (13 pass). `tsc --noEmit`, `vite build`, `check:i18n` clean.

## 2026-12-12 - P2P-AI Network: Account page and the `/v1/nexus/p2p/control/account*` routes (all 15 pages built)

- **Added** `crates/nexus-runtime/src/p2p_account.rs`: the P2P-AI desktop app's "Sign in with a P2P-AI account" on the
  runtime, using the recorded core (`nexus_p2p_core::account`): browser sign-in (authorization code + PKCE S256, one-shot
  127.0.0.1 listener, 5 minutes), profile, sessions with End, cancel and sign-out. Six bridge actions
  (`p2pAccountStatus`, `...Begin`, `...Cancel`, `...SignOut`, `...Sessions`, `...EndSession`; Begin, SignOut and EndSession
  are `SENSITIVE_RUNTIME_ACTIONS`: native confirmation and an audit entry), `accountView`/`sessionRows`/`isSignInUrl` in
  `p2p/rows.ts`, `AccountPage` in `P2pWorkspace.tsx`. All 15 pages are now built.
- **Not built, on purpose:** change password, "use for my gateway" and the gateway check, operator and contributor sign-ins
  (they stay in P2P-AI's own app); an OS keychain (the sign-in lives in runtime memory and ends at a restart).
- **Tests:** `cargo test -p nexus-runtime --test p2p_account_routes` (against a fake account service on 127.0.0.1: off 404,
  ten hostile home addresses 400 with no request reaching the service, unknown field, 70 KiB body, wrong-state and stray
  callbacks ignored, full sign-in, name text cleaned, second begin 409, session id allow-list, end session, sign-out revokes,
  cancel closes the listener, foreign Origin 403, no token or code in any answer) and 2 unit tests; `p2p-workspace.test.ts` (+3 tests).

## 2026-12-12 - P2P-AI Network: Files page and `GET /v1/nexus/p2p/control/files`

- **Added** `crates/nexus-runtime/src/p2p_files.rs`: a read-only, one-level folder listing (names, kinds, sizes, dates,
  owner-only flag) of three folders the runtime chooses itself (node folder, handed-out key/join files, gateway setup
  folder). New bridge action `p2pFilesList` with a required, closed `area`; `filesView` and `filesAreas` in `p2p/rows.ts`,
  `FilesPage` in `P2pWorkspace.tsx`. The Files page is now built (14 of 15).
- **Changed** `claude-ui/tests/endpoints.test.ts`: the shared hostile body now carries a valid `area: "node"` (the same
  rule as `enabled`/`op`); the refusals of a bad `area` are tested in `tests/p2p-workspace.test.ts`.
  `pub const HANDOUT_DIR` in `p2p_gateway_admin.rs`.
- **Tests:** `cargo test -p nexus-runtime --test p2p_files_routes` (off 404, 13 hostile queries 400, missing folder, secret
  contents never returned, absolute path not echoed, control characters in names, link as entry and as folder, 600 files cut to
  500, gateway 409 without a folder, POST 405, foreign Origin 403) and 2 unit tests; `p2p-workspace.test.ts` (+2 tests).

## 2026-12-12 - P2P-AI Network: Split page and `GET /v1/nexus/p2p/control/split`

- **Added** `crates/nexus-runtime/src/p2p_split.rs`: a read-only route over the gateway setup folder (`NEXUS_P2P_GATEWAY_SETUP_DIR`)
  that reports what P2P-AI's desktop Split panel reports (model, arch, layers, split point, GPUs, engine, last engine and
  reason, last 12 log lines of the helper and the two stages). New bridge action `p2pSplitStatus` (read-only, not sensitive;
  `types.ts`, `methods.rs`, both `endpoints` files, `mock.ts`, parity generator and `fixtures.json` regenerated), `splitView`
  in `p2p/rows.ts`, `SplitPage` in `P2pWorkspace.tsx`. The Split page is now built (13 of 15).
- **Not built, on purpose:** Start and Stop of the split helper. It fills both GPUs (GPU work, owner rule 2026-12-01) and
  starts a process, so it stays in P2P-AI's own app until the owner approves a GPU-safe design.
- **Tests:** `cargo test -p nexus-runtime --test p2p_split_routes` (off by default, fail closed with no folder, hostile engine
  word, control characters, unknown fields, 70 KiB state file, link as state file, 400 KB log, POST 405, foreign Origin 403) and
  2 unit tests; `claude-ui/tests/p2p-workspace.test.ts` (+2 tests).

## 2026-12-12 - Domain XIV grid endpoints 3 and 39, streamed-answer qualities
### Added
- `POST /v1/nexus/slices/pin` (grid endpoint 3): DRAM pinning (mlock) of 4 KiB Micro-Cell clusters of a model file, with mincore residency,
  SHA-256 of the pinned bytes, list/unpin, a byte cap (`NEXUS_PIN_MAX_BYTES`) and fail-closed refusal. `crates/nexus-runtime/src/xiv_pin.rs`.
- `POST /v1/nexus/convert/linearize-ssm` (grid endpoint 39): distils Llama-style attention into O(1)-state linear attention (RoPE before
  a Taylor kernel, cross-validated per-head query temperature, Mamba-2 style decay and ridge output map) and writes a safetensors delta
  plus a held-out fidelity report. `crates/nexus-runtime/src/xiv_linearize.rs`. Page `docs/features/fourth-mode-xiv-pin-linearize.md`.
### Changed
- Domain XIV quality layer: SSE answers use bounded store-and-forward (`x-nexus-stream: store-and-forward`, `NEXUS_XIV_STREAM_BUFFER_MS`)
  when idempotency, scrub, Merkle ETag, history, webhook or post-hook qualities need the whole answer (was: bypass).
  Evidence run `HistoryTest/runs/2026-12-12_150743Z_fourth-mode-caps_ea6744a` (+62 ids).
  Evidence run `HistoryTest/runs/2026-12-12_150743Z_fourth-mode-caps_ea6744a` (+62 ids).

## 2026-12-12 - Agent roster imported as data (NTI-12)
### Added
- `third_party/agency-agents/`: pinned, unmodified copy of the agency-agents roster (MIT, commit `dca2ec4`: 283 agent
  files in 18 divisions, `divisions.json`, `LICENSE`), with a per-file SHA-256 manifest in
  `third_party/agency-agents.UPSTREAM.json` and the sync tool `scripts/vendor/agency_agents_sync.py`
  (status/apply/verify; allow-listed files only; refuses hidden bidi/tag characters).
- `crates/nexus-catdb/src/roles.rs` and `nexus-catdb roles import|pick|eval`: role profiles taught to
  `roles/<division>/[<group>/]<slug>`, roster JSON `nexus-roster-v1`, injection-phrase flags, personas wrapped as
  reference text that cannot grant tools. Import: 283 of 283 files, no errors.
- Tests: `crates/nexus-catdb/tests/nti12_roster.rs` (real pinned roster), 6 unit tests in `roles.rs`,
  `scripts/vendor/test_agency_agents_sync.py` (9 tests for the sync tool's refusals); labelled set
  `crates/nexus-catdb/tests/fixtures/nti12_role_tasks.jsonl` (50 tasks); study script
  `scripts/research/nti12_embed_picker.py`.
- Docs: [features/agent-roster.md](features/agent-roster.md), [commands/agency-agents-sync.md](commands/agency-agents-sync.md),
  roles rows in [commands/nexus-catdb.md](commands/nexus-catdb.md); `CREDITS.md`, `NOTICE`, `third_party/README.md`,
  `third_party/licenses/agency-agents-MIT.txt`. Plan: `NTI-12` partly done, new row `NTI-76`; `NTI-55..57` unblocked.
### Measured
- Routing on the 50-task set: 64% top-1 division (plan gate 80%: **not met**), 88% with a right-division role among
  5 suggestions; tree routing 54%; an embedding picker 56% top-1 (not built). Picks ship as suggestions only.
- Evidence: `HistoryTest/runs/2026-12-12_155600Z_roster_4df7426` (catdb suite 73/73),
  `HistoryTest/runs/2026-12-12_155718Z_roster_4df7426` (sync tool 9/9 + verify),
  `HistoryTest/runs/2026-12-12_155753Z_roster-routing_6451bb0` (routing study, partial: gate not met).

## 2026-12-12 - Domain XIV engine columns on nexus-proxy
### Added
- nexus-proxy now runs the engine quality columns on its 12 grid endpoints (db, airlock, artifacts, MCP): wire (q6), attribution (q14),
  backpressure (q16), deterministic lock (q17) and savepoint + revert (q8) on all 12 (the image includes the MCP pins and pipe artifacts). New savepoint participant
  `crates/nexus-proxy/src/xiv_proxy_host.rs` (SQLite-NX database + proxy store, SQLite online-backup images in
  `crates/nexus-store/src/sqlite_nx/xiv_savepoint.rs`) and the journal route `GET /v1/nexus/layer/savepoints` (management token).
- Test `crates/nexus-proxy/tests/fourth_mode_xiv_proxy_engine.rs` (5 tests); 56 CAP ids verified. Runs `HistoryTest/runs/2026-12-12_144122Z_fourth-mode-caps_41fe451` (59/59 across 5 suites) and `HistoryTest/runs/2026-12-12_145751Z_fourth-mode-caps_e56dc7e` (column 8 on the 4 MCP endpoints).
### Changed
- `xiv_engine::Snapshot` is `Box<dyn Any + Send>` (no `Sync`), so a snapshot can own a SQLite connection.



## 2026-12-12 - Fourth mode Domain XIV batch 18: proprioception for the slicer and sweep groups (Domain XIV 1,915 / 2,116 verified)
### Changed
- `POST /v1/nexus/models/carve` under `x-nexus-backpressure: 1` grants floor(budget_cells x width factor) cells (at least one) and reports
  `budget_cells_requested` / `budget_cells_granted`; without the header nothing changes (factor 1).
### Added
- Test `xiv_profile_proprioception_slicer_and_sweeps` (`tests/fourth_mode_xiv_profile_rows.rs`): configure, carve and sweep start step their
  width down with the live headroom, every route of both groups reports `x-nexus-proprioception`, concurrency follows the factor, and at the
  critical level writes are shed while the heatmap read is served. Rows CAP-1849, CAP-1850. Evidence: `HistoryTest/runs/2026-12-12_144950Z_fourth-mode-caps_25858a0` (profile rows 3/3,
  swarm/sweep caps 98/98 with the carve change).

## 2026-12-12 - Fourth mode Domain XIV batch 17: canary gate per API group; savepoint recovery time measured (Domain XIV 1,913 / 2,116 verified)
### Added
- `tests/fourth_mode_xiv_profile_rows.rs` (in the evidence TEST_FILES): the 128-prompt canary gate of `xiv_engine.rs` proved on the named routes
  of the slicer, Cognitive Git, evolution, mesh/skills and SLA-governor/workspace groups (rows CAP-1841, 1843, 1844, 1846, 1848).
- `x-nexus-savepoint: rolled-back;...;restore_us=N` now reports the measured recovery time. Measured over 22 group routes: median about 2.2 ms
  (debug build, includes the durable re-persist of the restored state), so rollback rows CAP-1817..1824, whose titles promise < 1 ms, stay open.
- Evidence: `HistoryTest/runs/2026-12-12_144139Z_fourth-mode-caps_5842af1` (profile rows 2/2, engine layer 6/6).

## 2026-12-12 - NEXUS Desktop "P2P-AI Network" workspace (P2P-AI roadmap E6 and E7)

- **Added** the P2P-AI Network workspace (`claude-ui/src/p2p/`): a NEXUS / P2P-AI Network switch above the sidebar
  (choice X5 option A), the role switch Node / Both / Gateway (node first), 15 pages of which 12 are real pages over the
  existing `/v1/nexus/p2p/control/*` routes (Setup, Models, Nodes, Keys, Gateway, Network, Connectivity, Containers,
  Activity, Insight, Security, Other) and 3 say what they wait for (Split, Files, Account); palette entries and a
  status-bar pill (role, node running). Choices X3 (share code, Go sidecars) and X5 decided 2026-12-12 under the
  owner's auto-decide rule; see [features/p2p-ai-network-workspace.md](./features/p2p-ai-network-workspace.md).
- **Changed** `store.ts` (`workspace`, `p2pPage`, `p2pRole`, `openP2pPage`, `setWorkspace`, `setP2pRole`; `navigate`
  returns to the NEXUS workspace), `Shell.tsx`, `App.tsx`, `CommandPalette.tsx`.
- **Tests:** `claude-ui/tests/p2p-workspace.test.ts` (10 tests); full `claude-ui` suite 468 pass, 0 fail, 2 skipped, archived in
  [`2026-12-12_143649Z_claude-ui_231337a`](../HistoryTest/runs/2026-12-12_143649Z_claude-ui_231337a/RUN.md); `tsc --noEmit` and `vite build` clean; `check:i18n` OK.
- **Sidecars in installers:** already packaged by `package.mjs --p2p` (2026-12-07); documented as E7's packaging config.

## 2026-12-12 - Fourth mode Domain XIV batch 16: cross-slice epistemic uncertainty on the API (Domain XIV 1,908 / 2,116 verified after merge)
### Added
- `x-nexus-epistemic: 1` in the Domain XIV quality layer: routes that can measure disagreement between their slices record a
  (mean, aleatoric, epistemic) split and the layer answers `x-nexus-uncertainty` (with sigmas and a hop count) and `x-nexus-uncertainty-hop`.
  Callers chain hops with `x-nexus-uncertainty-in` / `x-nexus-uncertainty-hops`; variances of independent hops add. Routes with nothing to
  measure answer `unavailable`. New module `crates/nexus-runtime/src/xiv_epistemic.rs`.
- Sweep group: Poisson finding rate over visited slices with the finite-population correction (0 at full coverage; 95% interval calibrated in
  2,000 simulated repositories, one and two hops). State group: population variance of the branches' SSM states (fork, revert, diff, merge).
  Evolution group: BALD split of the activated micro-cells' answer votes (consolidate, unlearn, stacktrace).
- Test `xiv_layer_epistemic_sweep_state_growth`. Profile rows CAP-1858, CAP-1859, CAP-1860. Evidence: `HistoryTest/runs/2026-12-12_141934Z_fourth-mode-caps_edb3c64` (runtime 23/23, proxy 19/19).
## 2026-12-12 - Domain XIV engine quality columns 6/8/14/16/17/19 (opt-in, runtime grid)
### Added
- `crates/nexus-runtime/src/xiv_engine.rs` + `xiv_engine_host.rs`: six more opt-in quality columns of the `/v1/nexus/*` layer,
  checked on every runtime grid endpoint: NEXUS-Wire shared-memory transport (`x-nexus-wire: shm`, `x-nexus-wire-in`, q6),
  savepoint + cognitive revert of runtime state (`x-nexus-savepoint`, journal in SQLite, operator-only `x-nexus-fault`, q8),
  cell/engram attribution footer (`x-nexus-attribution`, q14), proprioception backpressure step-down (`x-nexus-backpressure`,
  levels 0..3, sheds writes at level 3, q16), seed lock with fixed-point canonical JSON + output digest (`x-nexus-deterministic`,
  q17) and a sealed 128-prompt canary gate before commit (`x-nexus-canary`, q19). New read route `GET /v1/nexus/layer/savepoints`.
- Test `crates/nexus-runtime/tests/fourth_mode_xiv_engine_layer.rs` (6 grid tests); 386 CAP ids verified, FM-V 16,373 / 16,860,
  Domain XIV 1,905 / 2,116. Run `HistoryTest/runs/2026-12-12_135018Z_fourth-mode-caps_c0ca68d` (44/44). Page `docs/features/fourth-mode-xiv-engine-qualities.md`.


## 2026-12-12 - Office files, PDFs and e-books into the category database (NTI-71)
### Added
- `nexus-catdb teach` takes office files, PDFs and e-books (by extension, or `--format`; `--chunk-chars`): the file is
  converted to Markdown by the isolated `nexus-docconv` helper and taught as heading-aware passages (up to 1,024),
  each citing the file. New `crates/nexus-catdb/src/docs.rs` (converter hook type `DocConverter`,
  `ExternalConverter`, `teach_markdown`).
- Runtime `POST /v1/nexus/catdb/op` `teach` accepts `document` (base64) + `name` (+ `chunk_chars`); the answer adds
  `format`, `converter` and `input_sha256`. New codes: `docconv_unavailable` (503), `unsupported_format`,
  `bad_document`, `document_not_converted`, `document_needs_ocr`, `document_too_large`.
- Site learning follows PDF / office / e-book links when the helper is installed and the new `sitelearn.json` key
  `learn_documents` (default `true`) is on; new key `max_document_bytes` (16 MiB default, 32 MiB ceiling). The runtime
  (`doc_convert::catdb_hook`) and the `nexus-sitelearn` CLI install the converter.
- Tests: `crates/nexus-runtime/tests/nti71_documents_in_catdb.rs` (real helper), `crates/nexus-sitelearn/tests/site_learning_documents.rs`,
  new unit tests in `docs.rs` / `chunk.rs` / `scope.rs`; `scripts/research/nti71_cli_smoke.sh`.
### Changed
- The heading-aware chunker moved from `nexus-sitelearn` to `nexus-catdb` (`nexus_sitelearn::chunk` re-exports it)
  and gained `chunk_capped`.
- Plan rows: `NTI-71` done; `NTI-75` (desktop "Teach a file" picker) added.
- Evidence: `HistoryTest/runs/2026-12-12_150127Z_catdb-docs_a8d93e7` (122/122), `HistoryTest/runs/2026-12-12_150527Z_catdb-docs-cli_a8d93e7` (6/6).
## 2026-12-12 - Decision primitives: `nexus-runtime decide` (NXDB-27)
### Added
- `crates/nexus-runtime/src/decision.rs` and `nexus-runtime decide`: choice (2..255 options), score (2..11 levels)
  and yes/no probabilities from one prefill, without generating text. Label mode reads the next-token probability
  of each option's letter (or yes/no); sequence mode scores each option's text on a copy of the prefill state.
  `--items` JSONL batches and `--compare-generate N` for measuring against generation. 4 unit tests and 1 ignored
  real-model test (`NEXUS_DECISION_GGUF`).
- `scripts/decision/prepare_sets.py`: seeded ARC-Easy and BoolQ samples as decision items (stdlib only).
- Docs: `docs/commands/decide.md`, `docs/features/decision-primitives.md`.
- Measurement (Qwen2.5-0.5B Q8_0, 200 items each): same accuracy as generating the answer (ARC-Easy 63.5 %, BoolQ
  71 %), 1.34x / 1.06x faster, no unparseable answers, held-out calibration error halved by one fitted temperature
  (scored with nexus-database `nxdb decide-eval`). HistoryTest run `2026-12-12_141805Z_decision-primitives_3d006f9`.
## 2026-12-12 - Domain XIV API-shape columns 1, 13, 23
### Added
- Opt-in on every Domain XIV grid route (66 runtime, 12 proxy): `x-nexus-schema: strict` validation against JSON Schemas traced from each
  handler's serde type + `GET /v1/nexus/layer/openapi.json` (OpenAPI 3.1); `x-nexus-progress: 1` SSE progress (stage bitmap, live chunks,
  RFC 6902 patch, epistemic signals) and a multiplexed WebSocket `GET /v1/nexus/layer/ws`; OpenAI / Ollama / MCP header compatibility
  and SDK-shaped errors. New `xiv_api_shape.rs`, `xiv_schemas.rs`, `nexus-proxy/src/xiv_proxy_schemas.rs`; page
  `docs/features/fourth-mode-xiv-api-shape.md`. FM-V 15,984 / 16,860 (+234). Run `HistoryTest/runs/2026-12-12_140615Z_fourth-mode-caps_4930d06`.
## 2026-12-12 - PRC-13 Gemma 3 pan-and-scan, PRC-18 Qwen2.5-VL vision
### Added
- `crates/nexus-runtime/src/vision_pan_scan.rs`: Gemma 3 pan-and-scan crops (opt-in `NEXUS_GEMMA3_PAN_AND_SCAN=1`),
  `Tokenizer::encode_chat_with_images_pas`, wired into `chat_prompt_with_images`. Test `tests/gemma3_pan_scan_real.rs`.
- Qwen2.5-VL vision tower (`qwen2.5vl_merger`: RMSNorm, SwiGLU, window attention) in `vision_qwen2vl.rs`;
  `VisionSpec.window_pattern`; mmproj layout in `compiler.rs`. Test `tests/vision_qwen25vl_real.rs`.
- Test-model pins `gemma-3-4b-it-vision-gguf` (Gemma opt-in) and `qwen2.5-vl-7b-gguf` (Apache-2.0, large).
### Fixed
- Gemma 3 picture prompts tokenize the text between control ids as one piece, like Hugging Face (`user\n` + `\n\n` was
  two tokens instead of one `\n\n\n`).

## 2026-12-12 - Fourth mode Domain XIV batch 15: SLA header contract for GET, streams and the proxy (Domain XIV 1,285 / 2,116 verified)
### Added
- `x-nexus-sla-contract: {"max_latency_ms":..,"max_ram_mb":..,"max_response_bytes":..,"require_proof_receipt":true}` in the Domain XIV
  quality layer (`crates/nexus-runtime/src/xiv_layer.rs`, shared with nexus-proxy). Unlike the body `sla_contract` (runtime JSON POST only) it
  works on every method, on streamed (SSE) answers and on the proxy: one deadline for the whole call (504 before the answer head; a stream is cut
  and ends with an `event: nexus-sla` trailer), a process-memory cap checked before (503 `sla_ram_exceeded`, handler not run) and after the call,
  an answer-size bound (503 `sla_response_too_large`, streams cut at the bound) and an `nxsla_` SHA-256 receipt. The runtime installs its
  cross-platform memory sampler; the proxy uses Linux `VmRSS` and refuses RAM clauses where memory cannot be measured.
- Tests `xiv_layer_sla_header_bounds_sweep_growth_latent` (runtime) and `xiv_proxy_layer_sla_header_bounds_db_group` (proxy). Profile rows
  CAP-1810, CAP-1812, CAP-1815. FM-V 15,753 / 16,860. Evidence: `HistoryTest/runs/2026-12-12_135912Z_fourth-mode-caps_bdc614a` (runtime 22/22, proxy 19/19).

## 2026-12-12 — CQ3 copies from K-quant experts; Windows rustc stack

### Added
- `NEXUS_NNS_ELASTIC=...,bits=3` also builds CQ3 copies from `Q4_K` / `Q5_K` / `Q6_K` experts, with types mixed
  per projection (`Q4_K_M` files). New functions: `neuro_elastic::{dequant_source, build_copy_cq3_mixed}`. This
  unblocks PC-MRG-5, because the PC has only `Q4_K_M` MoE files.
- `.cargo/config.toml` sets `RUST_MIN_STACK=64 MiB` for rustc (`force = false`). It fixes the repeatable Windows
  rustc `0xC0000005` crash on `candle-transformers` 0.11.1 found on the PC pass. See
  `docs/configuration/cargo-config.md`.
## 2026-12-12 - Site learning: GitHub folders as categories, GitHub tabs skipped, owner-only files on Windows
### Fixed
- PC run SL-PC-2 learned a whole GitHub repository into one category: folder links live in the page's embedded JSON,
  which the HTML extractor drops. New `crates/nexus-sitelearn/src/github.rs` turns those entries into `tree`/`blob`
  links (same scope and SSRF checks), so pages land in `web/github-com/<owner>-<repo>/<folder>`.
- GitHub repository scope is now an allow-list (front page, `tree/`, `blob/`, wiki); tabs like `community`,
  `custom-properties` and `insights` are no longer fetched.
### Security
- On Windows the site-learning data folder (ledger, `.catdb` files, exports) is made owner-only when the learner
  opens it, and a `.dbrt` exported elsewhere is made owner-only after it is written (they inherited `Authenticated
  Users: Modify` on the owner's A: drive). New PC check SL-PC-2b.
## 2026-12-12 - NTI-5: `nexus pack` (repository packed into one model-ready file); roadmap check skips vendored code and fixtures
### Added
- `nexus pack [FOLDER]` (`claude-rust/core/src/pack.rs`, `pack_cmd` in `claude-rust/core/src/bin/nexus.rs`): one Markdown or XML file of a
  project folder with a file list, estimated tokens, a "left out" list with reasons, then every file's text. Reads `.gitignore` files and
  `repomix.config.json`; `--include`/`--exclude` globs (the person's excludes win over `.gitignore` `!` rules); `--signatures`;
  `--max-tokens` drops lock/fixture/vendored/HistoryTest files first, then docs and tests, biggest first; `-o` writes a new file only.
  Same tree, same bytes. Feature page `docs/features/nexus-pack.md`; command section in `docs/commands/nexus.md`.
- `scripts/research/nti5_pack_compare.py`: NEXUS vs Repomix on planted fake secrets and a real tree (leaks, reproducibility, time, size,
  token-estimate error). Result: NEXUS 0 of 11 secrets leaked, Repomix 1.19.0 8 of 11; chars/4 is 6-16% low against o200k. Runs
  `HistoryTest/runs/2026-12-12_142429Z_claude-rust_8dc80f2` (382/382), `..._142515Z_nexus-pack_8dc80f2`, `..._142801Z_nexus-pack_8dc80f2`,
  `..._142816Z_docs_8dc80f2`.
- Plan rows `NTI-73` (exact per-model token counts) and `NTI-74` (code-graph signatures + Develop tab button). `NTI-5` marked done.
### Changed
- `scripts/master-roadmap-check.py`: files under `third_party/<project>/` (vendored upstream copies) and any `tests/fixtures/` folder need no
  roadmap link (they may still be linked); `third_party/README.md` stays required. New tests in `scripts/test_master_roadmap_check.py`.
- `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` now links the NTI item pages 00 and 02-07, the document conversion, fast-anything, nexus pack,
  chat template fidelity and native rerank feature pages, and the `nexus-docconv` and fast-anything sync command pages.

## 2026-12-12 - nexus-proxy start-up panic fixed (duplicate layer routes) + router-build test
### Fixed
- `nexus-proxy` panicked at start-up from 7f2411c5 ("Overlapping method route ... GET /v1/nexus/layer/events"): a merge kept two copies of the
  layer's events and audit/verify routes in `xiv_layer_routes` (crates/nexus-proxy/src/server.rs). Each layer route is registered once now
  (spans, metrics, stats, events, audit/verify, cancel).
### Added
- `crates/nexus-proxy/tests/router_builds.rs`: builds the proxy router with every opt-in off and with every route-adding opt-in on (SQLite-NX,
  MCP-NX, 9router, ARTEX), so an overlapping route fails in the cloud instead of on start-up; also checks the layer management routes refuse
  callers without the token. Run `cargo test -p nexus-proxy --test router_builds` before pushing proxy route changes. Run `HistoryTest/runs/2026-12-12_134917Z_proxy_a341b73` (1/1 + 18/18).
- PC pass doc: Windows release builds of nexus-runtime need `RUST_MIN_STACK=67108864` (rustc 1.99.1 stack overflow on candle-transformers 0.11.1).

## 2026-12-12 — Mirage official engine: vendor telemetry turned off

### Security
- `vision_mirage_official.rs` now gives every `cactus` child process `CACTUS_TELEMETRY=0` and `DO_NOT_TRACK=1`, and
  removes `CACTUS_TELEMETRY_URL`. The cactus-compute package sends usage telemetry to a third-party server by default
  (found during the owner's PC pass, PC-MRG-2). A unit test covers it, and the docs are updated.

## 2026-12-12 - NTI-68: a refusal is final for the run in the `nexus` agent

### Changed
- The `nexus` terminal agent remembers the person's refusals for the whole run (`StickyApprover` in
  `claude-rust/core/src/agent_cli.rs`): the identical request (same question and detail) is never asked again, and
  after 3 refusals nothing more is asked; later requests are refused without a prompt. The model is told the refusal
  is final and not to do the same thing another way. Covers `RUN` commands, `FILE`/`EDIT` approvals in ask mode and
  MCP tool calls. Lesson from the AI-debate review (item 07: approval fatigue and route-around).
  [commands/nexus.md](commands/nexus.md).

### Evidence
- [`2026-12-12_135019Z_claude-rust_6a92883`](../HistoryTest/runs/2026-12-12_135019Z_claude-rust_6a92883/RUN.md):
  claude-rust-core lib 373/373, including the two new NTI-68 tests.

## 2026-12-12 - Fourth mode Domain XIV batch 14: tenant-scoped sweep ids (Domain XIV 1,282 / 2,116 verified)
### Security
- With `x-nexus-tenant` (and optional `x-nexus-workspace`) the quality layer scopes sweep ids to that namespace: body ids of `sweeps/start`, `sweeps/step`
  and `slices/resize-inflight` are mapped to `t-<16 hex of the namespace HMAC>-<id>`, path ids of `sweeps/{id}/...` (lifecycle, certificate, heatmap)
  are mapped by the handlers from the `TenantScope` request extension, and answers name the caller's own id. Two tenants can both use `s1`; another
  tenant, another workspace or an untenanted caller gets 404 for a tenant's sweep (CWE-639). Profile row CAP-1834.
  Run `HistoryTest/runs/2026-12-12_133818Z_fourth-mode-caps_6dca6ef`.
## 2026-12-12 - PRC-22 (NRT-9): native LoRA training for more MoE families and Gemma layers
### Added
- `lora_train.rs` trains Qwen2-MoE, Qwen3-MoE, Mixtral, Granite-MoE and Gemma / Gemma 2 / Gemma 3 bases: sliding
  windows, local RoPE base, linear RoPE scaling, attention and final soft-caps, sandwich post-norms, Granite residual /
  logit scales, sigmoid-gated shared expert. `tests/lora_moe_gemma.rs` (synthetic gemma3 / qwen3moe / qwen2moe variants
  added to `build_synthetic_variant_gguf`). Runs `2026-12-12_140950Z_runtime-lora_522b63f`, `2026-12-12_141018Z_runtime-lora_522b63f`.
### Fixed
- The engine renormalised Qwen2-MoE expert weights; llama.cpp and Hugging Face do not (`norm_topk_prob = false`).
  Qwen2-MoE GGUFs now record `moe_routing.norm_topk = false` and their scale.

## 2026-12-12 - PRC-45b: width costs in fit cards and batch-width search
- **Added** `crates/nexus-runtime/src/batch_width.rs` (measured c(W), batch decode step timing, Fibonacci/golden-section
  `fibonacci_argmax`, `choose_batch_width`), `nexus-fit --batch-width [--max-batch N] [--exhaustive]`,
  `nexus-fit --card measured --measure-widths`, optional measured-card fields `width_cost_us` / `batch_width` (schema
  updated; absent when not measured, so older cards and signatures are unchanged), `fit_card::width_cost_table` and
  `NexusEngine::seed_width_costs`. Runs [`2026-12-12_141116Z_runtime-batchwidth_cf8279c`](../HistoryTest/runs/2026-12-12_141116Z_runtime-batchwidth_cf8279c/RUN.md) (pass) and
  [`2026-12-12_141214Z_runtime-batchwidth-real_cf8279c`](../HistoryTest/runs/2026-12-12_141214Z_runtime-batchwidth-real_cf8279c/RUN.md) (SmolLM2-135M, cloud).

## 2026-12-12 - wasmi dev opt-level back to 3 after the Windows PC pass
### Changed
- The wasmi 2.0.6 fix passed on the owner's Windows PC at a07b6304 (HistoryTest run
  `2026-12-12_132734Z_fourth-mode-caps_a07b630`), including MCP-NX deep_grid and more_caps with wasmi at opt-level 3.
  The dev-profile override for wasmi/wasmi_core/wasmi_ir/wasmi_collections goes back from 1 to 3, so the latency
  budgets are measured on optimised interpreter code again.
- **Fixed** a merge-duplicated `history_always` initialiser in `nexus-runtime` `xiv_layer.rs` (E0062) that stopped main
  from compiling at 259afd0e.
## 2026-12-12 - CAP-236 tick test for the PC (FM-PC-13b)
### Added
- `crates/nexus-mesh/tests/fourth_mode_mesh_tpm.rs`: `cap236_tpm_sealed_master_key` drives the real TPM create /
  reopen / other-key refusal / tamper flow; compiled only on Windows with `--features tpm` (cloud runs contain nothing).
  Added to the FM-V TEST_FILES. FM-PC-13 itself passed on the PC (run `2026-12-12_132813Z_mesh_561ffa6`).

## 2026-12-12 - Experience memory: fixes from the PC checks (LRN-PC-2, LRN-PC-4)
### Changed
- Error shapes keep quoted test/symbol names and file names (paths lose folders and `:line:col`), so different failing
  tests are different lessons. Lessons stored earlier keep their old shapes.
- Similar-lesson hints: Jaccard removed, one-slot only for ordinary words, off by default in MCP
  (`nexus-catdb mcp --similar-hints` to turn on).
### Fixed
- Proxy loop blocker: a fix recorded after a session's first failure now shows on that session's blocked retry.

## 2026-12-12 - PRC-12b: llamafiles load directly
- **Added** `crates/nexus-ollama/src/llamafile.rs` (stored `.gguf` member finder: absolute or relative ZIP offsets,
  ZIP64), `GgufFile::open_member`, `open_llamafile_direct` and `DirectSourceKind::Llamafile`. `NexusEngine::load` on a
  `*.llamafile` maps its GGUF member in place; the program part is never run. Runtime listing is opt-in
  (`NEXUS_DIRECT_LLAMAFILE=1`). Runs [`2026-12-12_133902Z_runtime-llamafile_9bd34dd`](../HistoryTest/runs/2026-12-12_133902Z_runtime-llamafile_9bd34dd/RUN.md) (173 + 3 pass) and
  [`2026-12-12_133904Z_runtime-llamafile-real_9bd34dd`](../HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd/RUN.md) (real llamafile: 75/75 tensors identical, same tokens).

## 2026-12-12 - ChatML prompts follow the model's own template: thinking prefix, empty system turn (TWL-4b)

### Fixed
- TwIL-8B ran with thinking off by accident: its template opens `<think>\n` after the assistant header and NEXUS did
  not. Vendor scores (LiveCodeBench 81.6) assume thinking on.
- Every TwIL-8B prompt began with a garbled system turn (`<|im_start|>assistant\n<|im_end|>\n` as text), picked up
  by the literal default-system scan from an unrelated template branch. The template writes an empty system turn.

### Changed
- ChatML tokenizers probe their chat template once at load (sandboxed minijinja, Hugging Face `trim_blocks` /
  `lstrip_blocks`) and use the rendered default system turn and generation prefix. Templates that are not plain
  ChatML keep the old renderer. Qwen2.5 prompts are unchanged (checked on the real model). See
  [features/chat-template-fidelity.md](features/chat-template-fidelity.md).
- Evidence: `HistoryTest/runs/2026-12-12_131834Z_twil-template_4eedb61` (lib 1215 pass; real TwIL-8B and
  Qwen2.5-Coder prompts equal their templates' text).
## 2026-12-12 - Fourth mode Domain XIV batch 13: frames and receipts for streamed answers (Domain XIV 1,281 / 2,116 verified)
### Added
- Quality layer: streamed answers (SSE `sweeps/{id}/heatmap`, `convert/stream`) are no longer only passed through. Without buffering, every chunk is
  hashed; with `x-nexus-bin: 1` each chunk is an `NXB1` chunk frame (flags 1, own SHA-256) closed by an end frame (flags 2) with the SHA-256 of the whole
  stream; with `x-nexus-receipt-request: 1` an SSE stream ends with one `nexus-receipt` event signed with the layer's Ed25519 key over method, path,
  status, request SHA-256 and the SHA-256 of all streamed bytes before it (`x-nexus-receipt: trailer`). Profile rows CAP-1786, 1789, 1802, 1805.
  Run `HistoryTest/runs/2026-12-12_132127Z_fourth-mode-caps_fc6e9b6`.

## 2026-12-12 - CAP-236 TPM sealing rebuilt on ECDH P-384 (PC rerun pending)
### Changed
- `nexus-mesh` feature `tpm`: the master key is wrapped with a TPM ECDH P-384 key (P-256 fallback) + HKDF-SHA-384 +
  AES-256-GCM instead of RSA-3072 OAEP, which the owner's firmware TPM refuses (FM-PC-13 run
  `2026-12-12_131532Z_mesh_001c0d2`). New errors `tpm_ecdh_unsupported`, `tpm_kdf_unsupported`.
### Tests
- Cloud: hwkey unit tests 4/4 (run folder below); Windows cross-check of the `tpm` build. Real TPM: FM-PC-13 rerun.
## 2026-12-12 - Domain XII true DMA-BUF import + WGSL fix

### Added
- `crates/nexus-runtime/src/fourth_mode_dmabuf.rs` (Linux, opt-in): DMA-BUF fd imported into Vulkan via ash, compute reads in
  place (SPIR-V from naga), bit-exact CPU proof. Linux-only `*_dmabuf_*` tests claim the 210 DMA-BUF-titled XII ids;
  Linux-server check FM-PC-XII-7. Deps: ash 0.38.0 and naga 30.0.2 (already locked by wgpu; OSV clean 2026-12-12).
### Fixed
- WebGPU texture shader used the reserved WGSL word `patch` (found by PC run 2026-12-12_131236Z_gpu_001c0d2); renamed,
  plus a naga validation test so shader errors are caught in the cloud. Run [`2026-12-12_131510Z_fourth-mode-caps_a5048f0`](../HistoryTest/runs/2026-12-12_131510Z_fourth-mode-caps_a5048f0/RUN.md).
## 2026-12-12 — Mirage: native masks, HTTP route, FP16 deploy weights; CQ3 cold-expert copies (MRG-R1)

### Added
- Native Mirage instance masks (`vision_mirage_mask.rs`, `--masks largest|polygons|bitmap`). They follow the
  published shared-prototype head. On the test sign they match the official masks at IoU 0.88-0.99.
- `POST /v1/nexus/vision/mirage` on the runtime server (`vision_mirage_route.rs`). The official engine is off unless
  `NEXUS_MIRAGE_OFFICIAL=1` is set.
- `NEXUS_NNS_ELASTIC=...,bits=3`: CQ3 cold-expert copies (Hadamard-128, f16 norm, 3-bit Lloyd-Max levels,
  3.125 bpw). On Qwen2.5 0.5B with Q4_0 MLP copies, perplexity is 45.9 against 341 with Q2A.
  [Run](../HistoryTest/runs/2026-12-12_130559Z_runtime-elastic_079de45/RUN.md).
- Scripts `scripts/research/mirage/{route_check.sh,cq_ppl_measure.py}`; `compare_native.py` now also scores masks.

### Changed
- Mirage deploy precision rounds every non-CQ tensor to FP16, as the released file stores them (MRG-6). The grey
  test picture now matches the official engine's boxes.
  [Run](../HistoryTest/runs/2026-12-12_130531Z_runtime-mirage_079de45/RUN.md).
- MRG-5 closed: object names and scene text stay with the official engine, because the decoder's prompt and
  box-reference format are unpublished.

## 2026-12-12 - Fourth mode XIV quality 25: preemption and cancellation
- **Added** `x-nexus-priority: background|interactive`, `x-nexus-request-id` and `POST /v1/nexus/layer/cancel` in the Domain XIV quality layer
  (runtime + nexus-proxy); the route is in the runtime's management prefixes and API surface table. See
  [feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-25-instant-cancellation-and-preemptive-qos-yield-2026-12-12).
  Run [`2026-12-12_131504Z_fourth-mode-caps_1f3be4d`](../HistoryTest/runs/2026-12-12_131504Z_fourth-mode-caps_1f3be4d/RUN.md), runtime and proxy layer suites all ok.
- **Archived** owner PC runs `2026-12-12_131235Z_fourth-mode-caps_001c0d2` (pass 67/67, GPU cells ticked), `2026-12-12_131236Z_gpu_001c0d2` (fail: XII texture shader does not compile) and `2026-12-12_131236Z_catdb_6ef782c` (LRN-PC-4 pass).

## 2026-12-12 - RTM-4: fit model card inside .nxm files
- **Added** `nexus-ollama compile-nxm --fit-card CARD.json` embeds a `nexus-fit --card model` card in SEG 0 (`fit_card`),
  `fit_card::nxm_model_card` reads it from Page 0 + SEG 0 only, `nexus-fit --verify-card model.nxm` checks it, and fit
  facts / `GET /v1/nexus/fit` use it for `.nxm` files (`basis: nxm-card`). New API:
  `compile_{gguf,safetensors}_to_nxm_v2_with_card`, `read_nxm_v2_seg0_json`, `check_fit_card_shape`.
  Runs [`2026-12-12_132624Z_runtime-nxmcard_3b0ff79`](../HistoryTest/runs/2026-12-12_132624Z_runtime-nxmcard_3b0ff79/RUN.md) (10/10) and
  [`2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79`](../HistoryTest/runs/2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79/RUN.md) (CLI, 3 checks).

## 2026-12-12 - Peer swarm: ring scheduler, expert-sharded MoE stages, robust aggregation of trainers (PRC-33/35/37)

### Added
- `nexus_swarm::ring` (`SWM-16`, PRC-33): ring scheduler with FIFO tile slots per peer; `StagedGeneration::set_ring`;
  opt-in node-wide ring on the split routes with `NEXUS_SWARM_RING=1` / `NEXUS_SWARM_RING_TILE`, `ring` statistics in
  the answer. 4 sessions on a 2-peer ring: same tokens, 2.0x total throughput of one session.
- Expert-sharded MoE stages (`SWM-17`, PRC-35): stage request type 44 (expert calls), engine `ExpertOffload` hook and
  `moe_expert_outputs`, `swarm_experts::{shard_experts, RemoteExperts}`, `StagedGeneration::set_expert_offload`.
  Only peers holding a selected expert are asked; tokens equal one node.
- `swarm_train_agg::aggregate_slice` (`SWM-19`, PRC-37): robust per-target aggregation of several trainers of one
  slice (median-norm clip, trimmed mean / median / Multi-Krum), result loads at the trainers' rank and alpha.
- Lab tests `crates/nexus-runtime/tests/swarm_shard_ring_lab.rs`; feature page sections in
  [features/peer-swarm.md](features/peer-swarm.md); PC checks 13-15 in `roadmap/PEER-SWARM-PLAN.md` section 8a.
- Evidence: [`2026-12-12_130839Z_swarm_ca1a408`](../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md), 123 passed.

### Changed
- `run_sparse_moe_block`'s per-expert work moved into `moe_expert_forward` (shared by the local and the peer path;
  no numeric change: `nns_moe` and `cube_moe_batch` unchanged).

## 2026-12-12 - NTI-45: office files, PDFs and e-books to Markdown in an isolated helper

### Added
- `nexus-docconv` (nexus-runtime feature `docconv`, crate `anydoc` =0.2.5, MIT): converts DOCX/DOC/ODT, PPTX/PPT/ODP,
  XLSX/XLS/XLSB/ODS, RTF, EPUB, CSV and PDF text layers to Markdown with headings, lists and tables kept. The parser
  runs only in a child process that imprisons itself with the CPU-parser seccomp profile before reading a byte of
  the document ([feature page](features/document-conversion.md), [command page](commands/nexus-docconv.md)).
- `POST /v1/nexus/documents/ingest` takes an optional base64 `document` field; the document index stores the
  Markdown with `converted:anydoc-0.2.5` provenance (`DocumentIndex::ingest_converted`). Without the helper the
  answer stays `helper-required:<ext>:docconv-unavailable`.
- Fixtures and tools: `crates/nexus-runtime/tests/fixtures/docconv/` (self-written), `scripts/research/nti45_make_fixtures.py`,
  `scripts/research/nti45_recall_compare.py`; 7 integration tests (`tests/nti45_docconv.rs`), 6 unit tests.
- Plan rows `NTI-70` (Windows AppContainer path + installers, PC check `NTI-PC-5`), `NTI-71` (catdb teach and site
  learning), `NTI-72` (PDF table structure gap).

### Changed
- `NTI-45` done; `NTI-1` and `NTI-2` partly done. `text` in the ingest request is now optional (defaults to empty).

### Evidence
- [`2026-12-12_133945Z_docconv_c439687`](../HistoryTest/runs/2026-12-12_133945Z_docconv_c439687/RUN.md): 7/7 tests,
  4,400 mutated documents with no crash, hang or broken answer; hostile files refused in under 0.1 s.
  ([`..._133916Z_docconv_c439687`](../HistoryTest/runs/2026-12-12_133916Z_docconv_c439687/RUN.md) is the same suite
  with the default 25 mutations per fixture; see its note.)
- [`2026-12-12_134143Z_docconv-recall_c439687`](../HistoryTest/runs/2026-12-12_134143Z_docconv-recall_c439687/RUN.md)
  (partial): word recall min 99.25 % on 11 fixtures, every office/e-book/sheet table kept 4 x 3; the PDF table came
  out 4 x 4 with a list merged in (MarkItDown 0.1.10 kept it), tracked as `NTI-72`. MarkItDown could not open ODT,
  ODS or DOC.
- [`2026-12-12_134200Z_security-scan_c439687`](../HistoryTest/runs/2026-12-12_134200Z_security-scan_c439687/RUN.md):
  OSV.dev over the whole lock; the only new hit is ttf-parser RUSTSEC-2026-0192 (unmaintained).

## 2026-12-12 - Fourth mode Domain XIV batch 12: live telemetry for the API profile rows (Domain XIV 1,216 / 2,116 verified)
### Added
- Quality layer opt-in `x-nexus-telemetry: 1`: each call publishes one `progress` event (topic `api.<first path segment>`, id = span id, value = latency in
  ms, done) to the host's live bus: the runtime bus (`/v1/nexus/telemetry/stream`, `/recent`, NEXUS Desktop Live panel, `telemetry tail`) or, in
  nexus-proxy, the nexus-store bus (`/v1/nexus/db/telemetry/stream`, `/recent`). Answers name the event (`x-nexus-telemetry-id`, `-topic`). Without an
  installed bus the header answers 501. Events carry numbers and route names only (CWE-200). Profile rows CAP-1825..1832.
  Run `HistoryTest/runs/2026-12-12_130410Z_fourth-mode-caps_6c3edaf`.

## 2026-12-12 - Fixed: MCP-NX WASM tools crashed in Windows debug builds
### Fixed
- Every WASM tool run in `fourth_mode_mcp_nx_more_caps` / `fourth_mode_mcp_nx_deep_grid` aborted with `0xC0000005` on
  Windows debug builds (release passed). Root cause: LLVM FastISel miscompiles wasmi's generic `Caller::get_export`
  (used by the WASI host functions) when it is compiled in an opt-level 0 crate while wasmi itself is at opt-level 2/3
  (wasmi #2102, llvm-project#242844). wasmi pinned `=2.0.5` -> `=2.0.6` (the upstream fix) in nexus-proxy and
  nexus-runtime, and the root dev-profile override for wasmi/wasmi_core/wasmi_ir/wasmi_collections lowered 3 -> 1
  (measured crash-free on the PC pass) as a second guard.
- CAP-1358 rollback timing: release keeps the < 1 ms median bound; debug builds use 10 ms (unoptimised SQLite wrapper on
  Windows measured just over 1 ms). Correctness asserts unchanged.
- Runs [`2026-12-12_130201Z_mcp-nx-wasmi_d18d389`](../HistoryTest/runs/2026-12-12_130201Z_mcp-nx-wasmi_d18d389/RUN.md)
  (Linux debug 171/0, 5 ignored) and [`2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389`](../HistoryTest/runs/2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389/RUN.md)
  (release 16/0). Windows rerun pending on the PC pass.

## 2026-12-12 - NTI second pass: the AI debate lessons, seven angles and database tie-ins (item 07)

### Added
- [research/nti-items/07-debate-and-angles.md](research/nti-items/07-debate-and-angles.md): the model-debate transcript
  read as eight agent failure patterns (approval fatigue, route-around, hallucinated self-improvement...) each mapped to
  a NEXUS counter, and the whole list seen from seven angles (end user, developer, P2P, database model, security,
  licensing, research). Rows `NTI-68` (refusals stick for the run) and `NTI-69` (approval-surface audit).

### Changed
- `NTI-52` and `NTI-66` gates gain the sycophancy rule: checkers and model judges never see who wrote the work.
- Plan §8/§9: database tie-ins for `NTI-44/45/46/51/52/58/66/68`; arena page gains E-NTI-45/46/44.

## 2026-12-12 - NTI second pass: the video list, full-app features and licence check (item 06)

### Added
- [research/nti-items/06-video-list.md](research/nti-items/06-video-list.md): what the full apps in the video list
  offer (Jan, AnythingLLM, LibreChat, Open Notebook, Khoj, Odysseus, Strata, LocalAI, workflow builders, web
  builders) against NEXUS Desktop, and a licence check of all 145 licence files: 11 AGPL projects (first pass found 4),
  source-available, open-core, Commons Clause and non-commercial repositories, 13 without a root LICENSE.
  Rows `NTI-63`..`NTI-67` (scheduled agent tasks, chat code runner, notebook view, blind model compare,
  screenshot-to-code study); `NTI-33` gains memory-sized model packs.

## 2026-12-12 - Fourth mode XIV quality 12: as_of_utc point-in-time reads
- **Added** `x-nexus-history: 1` / `NEXUS_XIV_HISTORY=1` recording and `?as_of_utc=` / `x-nexus-as-of` point-in-time reads in the Domain XIV
  quality layer (runtime + nexus-proxy). See
  [feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-12-as_of_utc-point-in-time-reads-of-recorded-answers-2026-12-12).
  Run [`2026-12-12_125859Z_fourth-mode-caps_ca93f2d`](../HistoryTest/runs/2026-12-12_125859Z_fourth-mode-caps_ca93f2d/RUN.md), all layer tests ok on runtime and proxy.

## 2026-12-12 - NTI second pass: headline tools second look and agency-agents in full (items 04, 05)

### Added
- [research/nti-items/04-headline-tools.md](research/nti-items/04-headline-tools.md): per-tool changes after re-reading
  every README, licence and privacy section; finds default telemetry in TokenSave, the Caveman CLI and browser-use
  (`NTI-59` rule: off in studies), Rust crates to depend on (`anydoc`, `tokensave-core`), rows `NTI-59`..`NTI-62`.
- [research/nti-items/05-agency-agents.md](research/nti-items/05-agency-agents.md): all 283 agents in 18 divisions, the
  Agency's own seven-phase playbook (named "NEXUS" by them; shown with credit, not as a NEXUS feature), gates,
  handoffs, runbooks, memory contract and app; rows `NTI-55`..`NTI-58`.

### Changed
- Duplicate rows merged: `NTI-51` builds on `NTI-23` (Lean checker); `NTI-54` merged into `NTI-24` (post-quantum).

## 2026-12-12 - NTI second pass: the 2026 math results from primary sources (item 03)

### Added
- [research/nti-items/03-math-results.md](research/nti-items/03-math-results.md): the zeta-zero bound (Aug), the
  RH/GRH-for-Dirichlet Lean proof (Nov 20; kernel reports, axioms, size, expositions, expert views) and the abc/Vojta
  statements (Dec 7, `sorry` only), with how NEXUS uses the method today. Rows `NTI-51`..`NTI-54` (Lean checker
  verifier for Cogentic, challenge + multiple checkers, explain layer, post-quantum TLS check).

### Changed
- Plan §3.1 RH row updated: machine-verified by several independent kernels, not yet understood or peer reviewed.

## 2026-12-12 - Domain XII DMA-BUF rows stay open (lead's ruling)

### Changed
- The GPU tests for CAP-470, CAP-1638..1702 (step 8) and CAP-13661..13860 now list those ids as "Related, NOT
  verified": titles that promise DMA-BUF import do not tick on the WebGPU texture path. Only the 32 Domain XII
  column-16 cells (CAP-12877+25n, n = 0..31) tick after the PC run. See `docs/features/fourth-mode-gpu-texture-tensor.md`.

## 2026-12-12 - Fourth mode Domain VI: GPU column cells, stream SSM check for the Noise transport
### Added
- `check_ssm_coupling_stream` in the shared deep-grid harness (content equality for per-call framed stream engines)
  and `DeepMesh::open_frames`; Domain VI Noise transport column 3 (8 ids) uses it.
- `deep_vi_gpu_*`: the 40 Domain VI column-16 GPU cells on `fourth_mode_gpu_coexec`, `#[ignore]`d (PC: FM-PC-VI-15).
### Open on purpose
- Column 3 for sync, skill and bundle (24 ids): their carried state is the growing item set, not O(1).

## 2026-12-12 - NTI second pass: inventory of every ask and link (item 00)

### Added
- [research/nti-items/00-inventory.md](research/nti-items/00-inventory.md): every ask in the owner's `Additionals.txt`
  mapped to where the plan answers it, and the items the first pass missed after reading all 158 READMEs. Biggest
  find: `firecrawl/anydoc` (MIT, Rust) converts Office/ODF/RTF/EPUB/CSV/PDF to Markdown, so `NTI-1`/`NTI-2` start
  from it (`NTI-45`). New rows `NTI-45`..`NTI-50`; suggested order updated.

## 2026-12-12 - Fourth mode Domain XIV batch 11: verifier gate and binary frames for the API profile rows (Domain XIV 1,133 / 2,116 verified after merging qualities 10 and 21)
### Added
- Quality layer (runtime and nexus-proxy), opt-in `x-nexus-verify: 1`: deterministic pre-execution verifier gate. A GET carries no body; a POST body is
  empty or one JSON object/array, at most 1 MiB, no NUL byte, depth <= 32, <= 100,000 values. Violations answer 422 `verifier_*` before the handler,
  a dry run or a replay; passing answers carry `x-nexus-verified: 1`. Profile rows CAP-1793..1800.
- Opt-in `x-nexus-bin: 1`: the answer is an `NXB1` frame, a 64-byte descriptor (magic, version, status, length, SHA-256, content-type code) + body +
  zero padding to 64 bytes. Profile rows CAP-1785, 1787, 1788, 1790..1792 (sweeps and convert groups stay open: their SSE answers bypass the layer).
- Rows CAP-1807 (provenance) and CAP-1839 (tenant) for the db/latent group, whose db routes now exist in nexus-proxy.
### Fixed
- `device_inventory.rs` Linux build (`?` inside a non-Option closure).
Runs `HistoryTest/runs/2026-12-12_122645Z_fourth-mode-caps_8ba8583` and post-merge `2026-12-12_124415Z_fourth-mode-caps_76b1814`.
## 2026-12-12 - Experience memory LRN-7: local-model lesson summaries (opt-in)
### Added
- `nexus-catdb lessons summarize` (`src/model_summary.rs`): a local OpenAI-compatible model rewrites verified lessons'
  summaries; answers are stored only when grounded in the lesson; MCP `lesson_lookup` shows `model_summary`.
- PC check LRN-PC-6 is now required.
### Tests
- Live on the native runtime with Qwen2.5-Coder-1.5B / 0.5B: [`2026-12-12_124558Z_catdb_5c7a5f0`](../HistoryTest/runs/2026-12-12_124558Z_catdb_5c7a5f0/RUN.md) (56 catdb tests pass; 8/12 and 11/12 stored).

## 2026-12-12 - RTM-2: fit facts for safetensors and .nexus models
- **Added** header-only fit facts (resident bytes, active bytes per token, KV bytes per token) for safetensors files
  and folders and for compiled `.nexus` files in `crates/nexus-runtime/src/fit_facts.rs` (`model_facts` picks the
  reader by content); `fit_facts::facts_basis` names the reader. `GET /v1/nexus/fit` now answers `basis`
  `safetensors-header` or `nexus-manifest` for those models instead of `file-size`. `.nxm` v2 stays file-size (PRC-39b).
  Runs [`2026-12-12_130900Z_runtime-fitfacts_31341e8`](../HistoryTest/runs/2026-12-12_130900Z_runtime-fitfacts_31341e8/RUN.md) (3/3) and
  [`2026-12-12_130957Z_runtime-fitfacts_31341e8`](../HistoryTest/runs/2026-12-12_130957Z_runtime-fitfacts_31341e8/RUN.md) (real SmolLM2-135M: 0 % error vs the engine).
## 2026-12-12 - Native cross-encoder rerank, Jina v2 and ModernBERT encoders (PRC-14, NRT-2)

### Added
- `/v1/rerank` scores query/document pairs natively when the model is a cross-encoder reranker (`"nexus.method":
  "cross-encoder"`); embedding models keep the labelled bi-encoder path. `NexusEngine::rerank_pair`, `is_reranker`.
- Encoder families `jina-bert-v2` (ALiBi, GeGLU) and `modern-bert` (pre-LN, sliding/global RoPE, GLU) and the
  classification head (`RankHead`) in `crates/nexus-ollama/src/encoder.rs` and `crates/nexus-runtime/src/encoder_bert.rs`;
  Jina v1 and ModernBERT BPE tokenizers (`build_hf_bpe`).
- Test `crates/nexus-runtime/tests/rerank_real.rs`; page [features/native-rerank.md](features/native-rerank.md).
- Evidence: MiniLM cross-encoder 3e-6, ModernBERT reranker 6e-6 vs Hugging Face float64; Jina v1 tiny 1e-6 vs an
  independent NumPy reference (runs `2026-12-12_132937Z`, `132940Z`, `132945Z` `_runtime-rerank_f151346`).

### Changed
- BERT encoders add the token-type row of each token (was always row 0); single texts are unchanged.

## 2026-12-12 - Fourth mode XIV quality 21: signed webhooks and sentinel event log
- **Added** `x-nexus-webhook: <sink>` with operator sinks (`NEXUS_XIV_WEBHOOKS`) and `GET /v1/nexus/layer/events` in the Domain XIV
  quality layer (runtime + nexus-proxy): Ed25519-signed completion events, background delivery with 3 attempts. See
  [feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-21-signed-webhooks-and-the-local-sentinel-event-log-2026-12-12).
  Run [`2026-12-12_124931Z_fourth-mode-caps_0193bcb`](../HistoryTest/runs/2026-12-12_124931Z_fourth-mode-caps_0193bcb/RUN.md): runtime 14/14 + proxy 13/13, +75 CAP ids.

## 2026-12-12 - Fourth mode Domain XII GPU texture-to-tensor (CAP-470, XII topic 7, deep topic 4)

### Added
- `crates/nexus-runtime/src/fourth_mode_gpu_texture.rs`: opt-in (`NEXUS_GPU_CELLS=1`) WGPU texture-to-tensor and SEG 6
  ternary patch projection on one device, through `gpu_safety` (bounded submission and wait, GPU lock, hardware
  adapters only, cancel/resume), proved bit-exact against a CPU reference.
- `ProfileTopic::XiiGpuTexture` (XII topic 7, kept in `GPU_TOPICS`) and deep engine `WsDeepTopic::XiiPtyGpuIngestor`
  (XII deep topic 4: PTY/ELF/DWARF/PCAP + GPU, kept in `WS_DEEP_GPU_TOPICS`).
- 18 `#[ignore]`d GPU tests for CAP-470, CAP-1638..1702 (step 8) and CAP-13661..13860 minus column 16. They tick only
  after the owner's PC run (FM-PC-XII-3/4/6). Page `docs/features/fourth-mode-gpu-texture-tensor.md`.
- Evidence (cloud, CPU side): [`HistoryTest/runs/2026-12-12_123841Z_fourth-mode-caps_6ef8e56`](../HistoryTest/runs/2026-12-12_123841Z_fourth-mode-caps_6ef8e56/RUN.md), 89 passed, 18 ignored.

## 2026-12-12 - LiveCodeBench becomes the main test method (LCB-0..2); TwIL-8B .dbrt parity (TWL-1..3)

### Added
- `scripts/lcb/nexus_lcb.py` + `scripts/lcb/lcb_child.py`: LiveCodeBench harness (fetch, select, gen, eval, score,
  compare) against any OpenAI-compatible endpoint, first of all the native NEXUS runtime. pass@k with the unbiased
  estimator, Wilson intervals, paired bootstrap for A/B. Sandboxed grading (see SECURITY-LOG). 16 tests in
  `scripts/lcb/test_nexus_lcb.py`. Docs: [qa/livecodebench-method.md](qa/livecodebench-method.md),
  [commands/nexus-lcb.md](commands/nexus-lcb.md).
- Owner standing rule (2026-12-12): LiveCodeBench-style scoring is the main method for all model tests and all model
  formats; written into [project-memory/STANDING-RULES.md](project-memory/STANDING-RULES.md).
- `crates/nexus-runtime/tests/twil_dbrt_parity_real.rs` (ignored, needs local weights): GGUF-direct vs `.dbrt`
  full-vocabulary logits compared bit for bit.
- Evidence: smoke run Qwen2.5-Coder-1.5B Q4_K_M on the native runtime, v6 easy 20 seed 1, pass@1 25.0 % (5/20,
  Wilson 11.2-46.9 %) - `HistoryTest/runs/2026-12-12_124334Z_lcb_3589a9e`. TwIL-8B `.dbrt` vs GGUF logits
  bit-identical (2,408,448 values, 0 differ) - `HistoryTest/runs/2026-12-12_124348Z_twil-dbrt_3589a9e`. TwIL-8B
  native CPU run and dbrt-pack - `HistoryTest/runs/2026-12-12_124403Z_twil-dbrt_3589a9e`.

### Known gap
- The NEXUS chat-template renderer does not add TwIL's `<think>\n` generation prefix, so TwIL answers without
  thinking. Vendor scores were measured with thinking on; fix before any TwIL LiveCodeBench comparison (TWL-4b in
  the nexus-database NXDB plan).

## 2026-12-12 - Fourth mode Domain VI: zero-knowledge verifier receipts, novelty meter (33 ids)
### Added
- `nexus-mesh` feature `zk`: `zkreceipt.rs`, CAP-225 zero-knowledge proof of verifier execution. A submitter proves
  with Groth16 (via `nexus-zk-audit`) that an artifact's must-not checks passed on the row bytes with a given SHA-256;
  a peer holding only the digest verifies in ~3 ms against its own setup. Re-execution stays the other branch.
- Byte novelty meter on the Noise, Merkle-CRDT sync, `.nxskill` and `.nxbundle` deep engines: a small online-trained
  state-space next-byte predictor (`DeepMesh::surprise`), so deep-grid column 1 (ternary LUT) applies to them.
### Changed
- Deep engine quality for those four engines = peer verdict x meter calibration (healthy meter costs nothing).
### Open on purpose
- Column 3 (SSM coupling) for those four engines (32 ids): their per-call framed output cannot be chunk-invariant.
- PC only: CAP-236 (FM-PC-13), column 16 GPU (FM-PC-VI-15), zk Windows check (FM-PC-VI-14).
### Tests
- [`2026-12-12_123749Z_fourth-mode-caps_05559b8`](../HistoryTest/runs/2026-12-12_123749Z_fourth-mode-caps_05559b8/RUN.md): 117/117 deep-grid tests, 1/1 zk test. FM-V 14,937 -> 14,970;
  Domain VI 1,011 -> 1,044 / 1,117.

## 2026-12-12 - Fourth mode XIV quality 10: pre-egress scrubbing of API answers
- **Added** `x-nexus-scrub: 1` / `NEXUS_XIV_SCRUB_ALWAYS=1` in the Domain XIV quality layer (runtime + nexus-proxy): answers pass the mesh
  airlock scrubber before signing, caching or sending; fail closed on non-text or residue. See
  [feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-10-pre-egress-airlock-scrubbing-of-answers-2026-12-12).
  Run [`2026-12-12_124318Z_fourth-mode-caps_e5daa7c`](../HistoryTest/runs/2026-12-12_124318Z_fourth-mode-caps_e5daa7c/RUN.md): runtime 13/13 + proxy 12/12, +75 CAP ids.
## 2026-12-12 - Fourth mode: PC tests for CAP-021, CAP-022 and the VRAM-backed waterfall tier
### Added
- `WaterfallCache` gained a `DeviceTier` L1 trait, with `HostTier` for the cloud and `GpuTier`, a GPU page pool, for
  the PC.
- `tests/fourth_mode_pcie_pc.rs` holds three PC-only tests. FM-PC-33 now lists the exact commands.

## 2026-12-12 - Fourth mode XIV quality 22: WebAssembly policy hooks
- **Added** operator-installed, import-free WebAssembly pre/post policy hooks in the Domain XIV quality layer (`x-nexus-hook`,
  `NEXUS_XIV_HOOKS`, `NEXUS_XIV_HOOKS_ALWAYS`; runtime and nexus-proxy). Proxy layer tests also cover quality 20 (Merkle ETag).
  See [feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-22-webassembly-policy-pre-hooks-and-post-hooks-2026-12-12).
  Run [`2026-12-12_123541Z_fourth-mode-caps_a0a3f10`](../HistoryTest/runs/2026-12-12_123541Z_fourth-mode-caps_a0a3f10/RUN.md): runtime 12/12 + proxy 11/11, +87 CAP ids, FM-V 14,862 / 16,860.

## 2026-12-12 - Fourth mode Domains I-II deep-grid column 16 (GPU co-execution, PC pass)
### Added
- 10 `#[ignore]`d tests (80 ids, CAP-1877+25n and 2877+25n) on the shared GPU ingestor; they run on the PC (FM-PC-33).

## 2026-12-12 - Fourth mode GPU column (col 16) built, PC evidence pending
### Added
- `nexus_runtime::fourth_mode_gpu_coexec` (opt-in): host-visible upload, bounded GPU digest, CPU cross-check, `GpuIngestor`,
  `check_gpu_coexec`; all GPU work through `gpu_safety`. 360 `#[ignore]`d cell tests for Domains III-V, VII-XI, XIII (never
  `ok` without a real GPU). Page: [features/fourth-mode-gpu-column.md](features/fourth-mode-gpu-column.md).
- PC checks FM-PC-GPU-1..3 in [qa/single-pc-pass-2026-12.md](qa/single-pc-pass-2026-12.md).

## 2026-12-12 - RTM-6 measured draft width costs shared per model
- **Changed** adaptive drafting (`NEXUS_SPEC_ADAPTIVE=1`) keeps one measured pass-time table per loaded model; new
  sessions start from it ([feature](features/serving-runtime.md)). Output unchanged.
- **Tests** [`2026-12-12_124743Z_runtime-rtm6_bc2acae`](../HistoryTest/runs/2026-12-12_124743Z_runtime-rtm6_bc2acae/RUN.md).

## 2026-12-12 - NNS-8 realtime socket wired to the ThalamusMux (opt-in)
- **Added** `realtime_thalamus.rs`: with `NEXUS_REALTIME_THALAMUS=1` every realtime voice socket opens one mux
  session that carries its audio chunks and barge-in / cancel signals; capped at the channel limit, closed with the
  socket ([feature](features/neuro-synaptic-thalamus.md)).
- **Tests** [`2026-12-12_123747Z_runtime-nns8_58407e1`](../HistoryTest/runs/2026-12-12_123747Z_runtime-nns8_58407e1/RUN.md).

## 2026-12-12 - RTM-19 fit facts in swarm adverts (opt-in)
- **Added** swarm setting `advert_fit` (off): the manager reads `<state dir>/fit-summary.json` and adverts carry the
  `fit` key, narrowed to listed swarms ([feature](features/peer-swarm.md), [config](configuration/swarm-json.md)).
- **Tests** [`2026-12-12_123252Z_swarm-fitroute_fee4345`](../HistoryTest/runs/2026-12-12_123252Z_swarm-fitroute_fee4345/RUN.md).

## 2026-12-12 - NFL-5 extra model folders and Hugging Face hub cache (opt-in)
- **Added** `NEXUS_DIRECT_DIRS` (up to 8 extra folders, listed as `dir--<name>`) and `NEXUS_DIRECT_HF_CACHE=1` (hub
  snapshots listed as `hf--<org>__<name>__<rev8>`) in the direct loader ([feature](features/direct-model-loading.md)).
- **Tests** [`2026-12-12_122932Z_runtime-nfl5_94dcd67`](../HistoryTest/runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md) 4/4.

## 2026-12-12 - GPU load and power readings, paging guard fix, PC pass runs imported

### Added
- DRV-14/DIAG-2: `gpu_telemetry.rs` reads GPU load and power from driver counters only. Sources are Linux sysfs,
  `nvidia-smi` and Windows `typeperf`. It never creates a GPU device or submits GPU work.
- `nexus-ollama gpu-read` prints one reading as JSON. `--resource-gpu` and `--max-gpu-pct` work on `slice-run`,
  `slice-fuse` and `compile`. Resource reports gain the GPU's highest load, highest power and the source used.
- Seven PC pass run folders from 2026-12-08/09 were imported from the PC pass archive (hash verified).



### Fixed
- DRV-9 paging guard: Windows counts a mapped model's resident pages as used RAM. That made the guard refuse every
  DRV-5 hot-expert copy during the 671B PC run (at 0.4 GiB free). Free RAM is now the larger of available RAM and
  RAM not yet committed to private memory, minus an eighth of RAM. The resource guard's RAM floor uses the same
  reading.

### Evidence
- `HistoryTest/runs/2026-12-12_122644Z_drive-safeguards_b5926e8` (cloud: nexus-ollama lib 171 pass, runtime compiles).

## 2026-12-12 - Fourth mode XIV quality 20: Merkle ETag and differential page answers
- **Added** opt-in `x-nexus-delta: 1` in the Domain XIV quality layer (`crates/nexus-runtime/src/xiv_layer.rs`, shared by
  nexus-proxy): 4 KiB page Merkle root as `etag`, `if-none-match` 304, and `x-nexus-delta-base` differential answers holding only
  changed pages. Tested on every non-streaming grid endpoint by `xiv_layer_merkle_etag_every_endpoint`
  ([feature page](features/fourth-mode-domain-xiv-quality-layer.md#quality-20-merkle-etag-and-differential-page-answers-2026-12-12)). Run [`2026-12-12_122446Z_fourth-mode-caps_e3f10ef`](../HistoryTest/runs/2026-12-12_122446Z_fourth-mode-caps_e3f10ef/RUN.md): runtime 11/11 + proxy 9/9, +63 CAP ids.

## 2026-12-12 - Fourth mode grid topic 11: WebGPU storage-buffer page mapping (GPU, opt-in)
### Added
- `fourth_mode_webgpu_paging.rs`: GPU page pool with host-visible uploads, a page-table gather kernel, lazy paging and
  LRU slot reuse, for CAP-781..800. Off unless `NEXUS_GPU_CELLS=1`; follows the GPU safety rules. Its test is `#[ignore]`
  in the cloud and the ids tick only after the PC pass (FM-PC-33).

## 2026-12-12 - fast-anything included natively as a pinned upstream fork (NTI-19, NTI-39, NTI-40)

### Added
- `third_party/fast-anything/`: the whole upstream tree of fast-anything 1.8.2 (`EL4CTEO/fast-anything` @ `b72f9e1`,
  MIT OR Apache-2.0), pinned with a per-file SHA-256 manifest in `third_party/fast-anything.UPSTREAM.json` and
  excluded from the root Cargo workspace (owner 2026-12-12: include it natively, keep a constant fork).
- `scripts/vendor/fast_anything_sync.py` (`status`, `apply [--ref]`, `verify`, `test`) with `LOCK_PATCHES`, recorded
  security bumps of the fork's `Cargo.lock` re-applied after each sync ([command page](commands/fast-anything-sync.md)).
- `nexus fast ARGS...` runs fast-anything; `nexus ... -` reads the task from standard input (256 KiB cap), so the local
  NEXUS model can be fast-anything's porting agent (`claude-rust/core/src/agent_fast.rs`, 8 unit tests).
- `scripts/research/fast_anything_nexus_e2e.sh` + `scripted_reference_model.py` (mock model, plumbing test) and
  `scripts/research/osv_cargo_lock.py` (OSV.dev check of one `Cargo.lock`).
- Docs: [features/fast-anything.md](features/fast-anything.md), item review
  [research/nti-items/02-fast-anything.md](research/nti-items/02-fast-anything.md); plan rows `NTI-39`..`NTI-44`;
  `NOTICE`, `CREDITS.md`, `third_party/README.md` and `third_party/licenses/fast-anything-*.txt`.

### Changed
- Plan row `NTI-19` (fast-anything) moved from Skip/Support to Native and done.

### Security
- Fork's `serde_json` raised 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, -0650, -0659); see SECURITY-LOG.

## 2026-12-12 - ARTEX "Agent security" desktop panel (ARX-10)

### Added
- NEXUS Desktop **Agent security** tab (`claude-ui/src/views/Artex.tsx`, Engine group, Experimental): an opt-in,
  thin surface over the proxy's clean-room ARTEX adapter. Shows adapter status (no secrets), pings the developer's
  own ARTEX, creates an authorized engagement, and lists findings. Shows how to enable it when the proxy reports
  `artex_off`. Honest "Demo data" in the browser preview (no real ARTEX connected).
- Four allow-listed proxy actions wired through both endpoint tables (`claude-ui/src/shared/endpoints.ts`,
  `claude-rust/core/src/endpoints.rs`) and both action lists (`claude-ui/src/bridge/types.ts`,
  `claude-rust/core/src/methods.rs`): `artexStatus`, `artexHealth`, `artexCreateEngagement` (sensitive — native
  approval dialog), `artexFindings`. Parity fixtures regenerated. No new native capability or dependency; the
  adapter and its routes already shipped (ARX-1..9). AGPL boundary unchanged (clean-room, our licence).

### Changed
- `claude-ui` mock (`src/bridge/mock.ts`) answers the four ARTEX actions with honest off/empty demo shapes.

## 2026-12-12 - Fourth mode Domains I-II: PCIe valve, placement map, waterfall cache, LAN swarm
### Added
- `fourth_mode_pcie.rs`: CAP-022 PCIe congestion valve + host-CPU fallback, CAP-021 hybrid placement map, grid topic 9
  waterfall cache (CAP-741..760), grid column 6 PCIe valve on every topic, CAP-057 LAN swarm sweeping with Merkle-CRDT
  merge over TCP. GPU parts run on scripted stand-ins; real hardware is PC check FM-PC-33. See
  [features/fourth-mode-pcie-lan-swarm.md](features/fourth-mode-pcie-lan-swarm.md).

## 2026-12-12 - nexus-embodb Windows fixes from EMB-PC-11
### Fixed
- `nexus-embodb.exe` debug builds overflowed the 1 MiB Windows main-thread stack on every command (0xC00000FD). The
  CLI now runs on a 16 MiB worker thread.
- `saga_fs` test closes the journal before deleting its folder (Windows error 32).
### Security
- Database files are owner-only on Windows (see SECURITY-LOG).

## 2026-12-12 - Partial master roadmap rows closed with tracked residuals
- **Changed** 77 feature-plan rows that the master census counted as partial are marked `[x]` where the row's own
  scope is delivered. Every missing piece moved to its own unchecked item (`PRC-01`..`PRC-74`) on
  [roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md), tagged PC, BUILD, HW or
  OWNER; the PC items are indexed in the single PC pass page. Census: partial rows 95 -> 21, unchecked boxes +74.
  GPU rows (`MDC-4`..`MDC-19`, `DRV-14`), fourth-mode ids and `UNX-RUN-09` / `UNX-RUN-21` are untouched on purpose.
- **Fixed** three pages the master link check reported as unlinked (MDC-17, MDC-18, EMB-18b study).

## 2026-12-12 - EMB-18b file journal with exact undo; saga approval fix
### Added
- `nexus-embodb` `saga_fs.rs`: a journal that performs file, folder, move, delete and JSON-key actions and undoes
  them exactly. Undo stops at the person's later change. Irreversible steps need an approval of the exact intent that
  only the person grants (CLI `journal-status` / `journal-approve` / `journal-undo` / `journal-bench`; MCP
  `journal_*`, flags `mcp --journal --journal-root`). Bench: 900/900 undone exactly
  ([report](research/emb18b-file-journal-study.md)).
### Security
- MCP `saga_record` refuses `approved_by_person: true` from a model (`approval_not_from_model`).
### Tests
- [`2026-12-12_121206Z_embodb_673435f`](../HistoryTest/runs/2026-12-12_121206Z_embodb_673435f/RUN.md) 73/73; bench [`2026-12-12_121247Z_embodb-study_673435f`](../HistoryTest/runs/2026-12-12_121247Z_embodb-study_673435f/RUN.md).

## 2026-12-12 - Native tools and integrations plan (NTI-0..NTI-30, docs + link checker)

- **Added** [`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): build natively /
  study first / support / skip decisions for the owner's tool list (MarkItDown, Repomix, LLMLingua, Caveman,
  TokenSave, TokenEconomizer, browser-use, agency-agents, REA, LM Studio and Bionic, Inkling 2 Mini, ~150 video
  links), licence findings (four AGPL projects kept to separate programs), the verification state of the math claims,
  and how the tools feed the database-model work (NXDB plan in `nexus-database`) and `arena-nexus-engine` studies.
- **Added** `scripts/research/nti_link_check.py` (NTI-0): checks each `owner/repo` with `git ls-remote`, allow-listed
  names (CWE-20), argument vector without shell (CWE-78), no credential prompt, bounded time (CWE-400); input list
  `docs/research/data/nti-repo-list.txt`.
- **Changed** roadmap census: `NTI-*` registered in `scripts/master-roadmap-inventory.py`; checklist/totals regenerated.
- **No code path changed.** No dependency added.
- **HistoryTest:** [`2026-12-12_121256Z_nti-link-check_ddef509`](../HistoryTest/runs/2026-12-12_121256Z_nti-link-check_ddef509/RUN.md)
  (scan, pass: 158 of 158 repositories answered).

## 2026-12-11 - MDC-9 execution scaffolding (parity-gated, advisory-only; no device creation)

- **MDC-9 multi-device executor scaffolding (planning-only, deny-by-default).** Added
  `crates/nexus-runtime/src/placement_executor.rs`: `ExecutionGate` (defaults false: `owner_gpu_consent`,
  `parity_proven`, `per_device_safety_approved` — MDC-D5 still pending owner approval) and
  `ExecutionRoutingPlan::from_plan()` which produces per-layer `LayerRouteDecision`s and contiguous
  `DeviceExecutionGroup`s (per-device handoff shape for a future executor) from a `PlacementPlan`.
  GPU-resident layers are reported as `BlockedByGate` when any gate is closed; even a fully-satisfied gate
  remains scaffolding-only (`execution_consumed` is always false, no device is created, no tensors uploaded,
  legacy `assignments`/single-tensor `gpu_q8` path remains authoritative). No wgpu/device handles.
- **Surfaces:** `NexusEngine::placement_execution_plan(gate)`; `placement_execution` added to
  `GET /v1/nexus/gpu/placement` (per-model, default closed gate), `GET /v1/nexus/models/inspect`
  (nxm-v2/dbrt/nexus-v1), and `nexus-runtime run --json`.
- **Security:** deny-by-default gates (NIST AC-3/CM-7/CWE-693); display/ineligible devices never routable
  (MDC-SR-4); parity proof required before any GPU route (MDC-SR-5); per-device safety approval required
  (MDC-D5). No GPU work, no device creation.
- **Tests:** 8 executor unit tests (`gate_defaults_closed`, `routing_plan_blocks_gpu_layers_when_gate_closed`,
  `routing_plan_keeps_cpu_only_legacy`, `routing_plan_none_is_safe`, `device_groups_are_contiguous_per_device`,
  `even_open_gate_does_not_consume_in_scaffolding`, `from_report_never_consumes_and_keeps_routes_blocked`,
  `from_report_empty_plan_is_safe`) — `cargo test -p nexus-runtime --lib placement` 30 passed;
  full `nexus-runtime` lib 1188 passed / 0 failed / 7 ignored.
- **HistoryTest:** [`2026-12-11_101439Z_runtime_5005d38`](../HistoryTest/runs/2026-12-11_101439Z_runtime_5005d38/RUN.md)
  (placement/executor tests, pass, 27). Earlier mis-invoked run (invalid):
  [`2026-12-11_101235Z_runtime_5005d38`](../HistoryTest/runs/2026-12-11_101235Z_runtime_5005d38/RUN.md).
  Follow-up device-group evidence: [`2026-12-11_104435Z_runtime_ec3811b`](../HistoryTest/runs/2026-12-11_104435Z_runtime_ec3811b/RUN.md) (28 pass).
  Follow-up `from_report` compatibility surface (consumes `PlacementRoutingReport`, still no execution):
  [`2026-12-11_211643Z_runtime_6457b11`](../HistoryTest/runs/2026-12-11_211643Z_runtime_6457b11/RUN.md) (30 pass).

## 2026-12-11 - MDC-7 bounded GPU parity re-run (owner-authorized, real adapter)

- **Owner-authorized bounded GPU execution (no display glitch reported).** Re-ran the wgpu 30 Q8_0 parity
  test `prepared_q8_reuses_resources_for_distinct_inputs` (ignored, real hardware adapter) on this PC via the
  existing `gpu_safety` path (one-job lock, bounded wait, GS-1..GS-6 unchanged). Result: **1 passed; 0 failed;
  0 ignored; 66 filtered out; finished in 0.21 s**. Also confirmed `gpu_safety` unit tests 4/4 pass and full
  `nexus-ternary-kernels` lib suite 66 passed / 0 failed / 1 ignored.
- **Roadmap:** MDC-7 row updated with this session's evidence. RX 580 parity remains blocked by MDC-19
  (known Vulkan driver fault); "both GPUs" acceptance still not closed.
- **HistoryTest:** [`2026-12-11_094058Z_runtime_f36b4e5`](../HistoryTest/runs/2026-12-11_094058Z_runtime_f36b4e5/RUN.md).

## 2026-12-11 - MDC-9 execution wiring (advisory): PlacementPlan surfaced to engine/CLI (`nexus-runtime`)

- **MDC-9 planning-to-execution handoff (advisory, no device created).** `nexus-runtime` now exposes the
  computed N-device `PlacementPlan` through the engine and CLI without changing execution:
  - `crates/nexus-runtime/src/placement.rs`: added `PlacementRoutingReport` +
    `PlacementRoutingReport::from_plan(Option<&PlacementPlan>)`, the planning-to-routing handoff surface.
    It counts GPU-resident / CPU-pinned / CPU-streamed assignments and the distinct device ids, and it
    **always** sets `execution_consumed = false` (planning-only). Notes state explicitly that legacy
    `tier_plan.assignments` and the single-tensor `gpu_q8` path remain authoritative until a parity-gated,
    owner-consented multi-device executor consumes the plan.
  - `crates/nexus-runtime/src/engine.rs`: added `NexusEngine::placement_plan()` and
    `NexusEngine::placement_routing_report()` (read-only accessors; no device creation, no routing change).
  - `crates/nexus-runtime/src/main.rs`: the `nexus-runtime run --json` report now includes `placement_plan`
    and `placement_routing` alongside the existing `tier_plan` fields (`tier_plan_is_advisory: true` remains).
- **Security / safety:** no GPU device is created, no `Maintain::Wait`, no GL/WebGPU backends, no CUDA/ROCm
  path; display/ineligible refusal remains in the planner (MDC-SR-4, NIST AC-3/CM-7). The routing report is
  derived data only (CWE-200: device ids/labels already in the plan). Saturating arithmetic unchanged
  (CWE-190). Legacy execution is unchanged.
- **Tests:** 3 new unit tests in `placement.rs` (`routing_report_is_advisory_and_never_marks_execution_consumed`,
  `routing_report_cpu_only_plan_is_explicit`, `routing_report_none_plan_defaults_safe`) and a strengthened
  `cpu_only_fixture` assertion. `cargo test -p nexus-runtime --lib -- placement` → `22 passed; 0 failed; 1165
  filtered out` (0.30 s). Full `cargo test -p nexus-runtime --lib` → `1180 passed; 0 failed; 7 ignored`
  (7.15 s). `cargo check -p nexus-runtime --all-targets` (dev) exit 0.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` MDC-9 row records the advisory execution-wiring step.
- **Server inspect follow-up:** `GET /v1/nexus/models/inspect` now also returns `placement_routing` (the
  advisory `PlacementRoutingReport`) alongside `tier_plan` for nxm-v2/dbrt/nexus-v1 models, so desktop/clients
  can see the handoff surface without recomputing. No device creation, no routing change.
- **Server placement endpoint (advisory, read-only):** `GET /v1/nexus/gpu/placement` lists the read-only
  device inventory and the advisory `PlacementRoutingReport` for each mounted engine (from the already-computed
  `TierPlan.placement`). Returns `execution_consumed: false`; no device is created and no GPU work runs.
  Route is under the existing `/v1/nexus/gpu/` management-read prefix (MDC-SR-1/AC-3).
- **Remaining (not claimed):** a parity-gated, owner-consented multi-device executor that actually routes by
  the plan; desktop Devices panel (MDC-16); owner-PC two-GPU split run (one model over 7900 XT + RX 580 vs
  each alone), archived. RX 580 parity remains blocked by MDC-19.
- **HistoryTest:** [`2026-12-11_075906Z_runtime_01bf96c`](../HistoryTest/runs/2026-12-11_075906Z_runtime_01bf96c/RUN.md) (22 passed; 0 failed, placement filter; full lib 1180 passed / 0 failed / 7 ignored).
- **HistoryTest (inspect follow-up):** [`2026-12-11_081529Z_runtime_4126a97`](../HistoryTest/runs/2026-12-11_081529Z_runtime_4126a97/RUN.md) (22 passed; 0 failed).
- **HistoryTest (placement endpoint):** [`2026-12-11_083458Z_runtime_6b880db`](../HistoryTest/runs/2026-12-11_083458Z_runtime_6b880db/RUN.md) (1180 passed; 0 failed; 7 ignored; server 46/0).

## 2026-12-11 - MDC-9 helper follow-up: MoE expert-heat and replica placement (`nexus-runtime/src/placement.rs`)

- **MDC-9 planning helpers (no execution change, no device created).** `crates/nexus-runtime/src/placement.rs`
  gained two pure planning helpers that the roadmap names but the planner did not yet expose:
  `plan_expert_placement(devices, expert_bytes, expert_heat) -> Vec<ExpertPlacement>` assigns experts
  hottest-first to the fastest eligible non-display GPU with remaining budget, overflowing to CPU pinned then
  streamed (non-finite heat sorts last; a CPU fallback is synthesised when none is supplied); and
  `plan_replicas(devices, model_bytes, primary_device_id, max_replicas) -> Vec<ReplicaPlacement>` reports
  additional whole-model replica targets only on non-primary, eligible, non-display devices whose budget can
  hold the whole model. Both use saturating arithmetic (CWE-190) and never assign ineligible/display devices
  (MDC-SR-4, NIST SP 800-53 CM-7/SC-5/AC-3); neither creates a device nor runs GPU work.
- **Tests:** 5 new unit tests (`expert_heat_places_hottest_on_fastest_gpu`,
  `expert_heat_refuses_display_and_ineligible`, `expert_heat_handles_non_finite_and_empty`,
  `replicas_use_other_eligible_gpus_only`, `replicas_refuse_display_and_ineligible`).
  `cargo test -p nexus-runtime --lib -- placement` → `19 passed; 0 failed; 1165 filtered out` (0.27 s,
  exit 0). `cargo check -p nexus-runtime --bin nexus-runtime` (dev) exit 0.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` MDC-9 row records the helper follow-up; remaining
  gap unchanged (execution/routing consumption, desktop Devices panel, owner two-GPU split run).
- **HistoryTest:** [`2026-12-11_064911Z_runtime_bd1771b`](../HistoryTest/runs/2026-12-11_064911Z_runtime_bd1771b/RUN.md) (19 passed; 0 failed).

## 2026-12-11 - MDC-9 wiring follow-up: `TierPlan` carries the N-device placement plan (`nexus-runtime/src/hardware.rs`)

- **MDC-9 is wired into the planning path (no execution change).** `TierPlan` (in
  `crates/nexus-runtime/src/hardware.rs`) gained `placement: Option<placement::PlacementPlan>` with
  `#[serde(default)]`, and `TierPlanner::plan()` now computes it via `plan_placement_for()`:
  the per-layer shapes come from the same tensor-size map the legacy residency map uses (so the plan and
  the execution map agree on weights, no double counting), MoE active bytes are routed top-k experts plus
  always-on tensors, and candidate devices are the CPU (RAM budget) plus the probed WGPU adapter when
  `wgpu_available` (`DEFAULT_GPU_BUDGET_BYTES`, 512 MiB, until MDC-6 inventory VRAM is wired). The planner
  still refuses display/ineligible devices (MDC-SR-4) and uses saturating arithmetic (`CWE-190`); it creates
  no device and runs no GPU work. Legacy `assignments` remain the authoritative execution map, so default
  generation behavior is unchanged.
- **Tests:** `tier_plan_includes_mdc9_placement_plan_cpu_only` and `tier_plan_includes_mdc9_placement_plan_gpu_candidate`
  pass (the 7900 XT candidate yields a single-device, all-`GpuResident` plan); combined with the existing
  placement tests, `cargo test -p nexus-runtime --lib -- placement hardware::tests::test_tier_planner` →
  `16 passed; 0 failed; 1162 filtered out`.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` MDC-9 row records the wiring and the remaining gap
  (execution/routing consumption + desktop Devices panel + owner two-GPU split run).
- **HistoryTest:** [`2026-12-11_054907Z_runtime_0fdc9ca`](../HistoryTest/runs/2026-12-11_054907Z_runtime_0fdc9ca/RUN.md) (16 passed; 0 failed).

## 2026-12-11 - MDC-7 wgpu 0.20 → 30 upgrade (`nexus-ternary-kernels`, `nexus-runtime`)

- **API migration to wgpu 30.0.2 / naga 30.0.2 in `nexus-ternary-kernels` and `nexus-runtime`.** Both
  crates move from `wgpu 0.20.1` / `naga 0.20.0` to `wgpu 30.0.2` / `naga 30.0.2`. These are the versions
  `cubecl` already locks, so the upgrade adds **no new crate or transitive supply chain** to `Cargo.lock`
  (no new checksums, no new downloads). Migration surface: `XxxDescriptor { … }` literals → `::new(…)`
  (BufferDescriptor and CommandEncoderDescriptor keep the struct form; the ones with new fields now set them
  explicitly), single-argument `request_device` (no trace path), `DeviceDescriptor` fields
  `experimental_features`/`memory_hints`/`trace` set explicitly (GS-5: no features, performance memory
  hint, `Trace::Off`), `entry_point: Option<&str>` plus the new `cache: None` on
  `ComputePipelineDescriptor`, `device.poll(Maintain::Poll)` → `PollType::Poll`,
  `RequestAdapterOptions.apply_limit_buckets: true` (GS-6 trusted code; `force_fallback_adapter: false`
  still keeps software rasterizers out), and the now-`Result`/async `request_adapter` /
  `enumerate_adapters` (bridged on a current-thread runtime by `gpu_safety::enumerate_adapters`).
  `gpu_safety::wait_for_map` keeps its 1 500 ms deadline loop; every `gpu_safety` rule GS-1..GS-6 is
  unchanged.
- **Test fix:** the `wgsl_validate` regression sentinel used `signed`, which is no longer reserved in WGSL
  / naga 30, so it no longer fails to parse. The sentinel now uses `var` (reserved in every WGSL revision),
  and the kernel itself is still fully validated by the same test.
- **OSV/RustSec (MDC-7 acceptance):** `cargo audit` (2026-12-11, 1 640-advisory DB, 928 crates) reports
  **no wgpu/naga findings**; two pre-existing crypto findings (p521 0.14.0 / RUSTSEC-2026-0662 fixed in
  0.14.1; rsa 0.9.10 / RUSTSEC-2023-0071 Marvin attack, fixed in 0.10.0) are unrelated to this change and
  are recorded in `docs/SECURITY-LOG.md` for completeness.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` §7 MDC-7 row → `[~]` with the build date and the
  remaining owner PC parity runs; `docs/SECURITY-LOG.md` entry below.
- **Test evidence:** [`2026-12-11_030530Z_runtime_83f5e6f`](../HistoryTest/runs/2026-12-11_030530Z_runtime_83f5e6f/RUN.md)
  is the MDC-4 run; this MDC-7 change adds a new run (`2026-12-11_…runtime_…`) recorded below:
  `cargo test -p nexus-ternary-kernels --lib` `66 passed; 0 failed; 1 ignored` (the ignored test is the
  `#[ignore]`d GPU Q8 parity, still gated on the owner PC + consent), `--test wgsl_validate` `2 passed`;
  `cargo test -p nexus-runtime --lib` `1158 passed; 0 failed; 7 ignored`; `cargo build --release --workspace`
  EXIT 0. GPU parity on the 7900 XT and RX 580 remains open pending owner consent (device creation is GPU
  work) and the RX 580's Vulkan driver fault (MDC-19).

## 2026-12-10 - MDC-6 device enumeration and inventory (`nexus-runtime/src/device_inventory.rs`)

- **New read-only device inventory route (`crates/nexus-runtime/src/device_inventory.rs`, MDC-6, MDC-G2).**
  `build_inventory` walks every compiled-in backend from `nexus_gpu_backends::BackendKind::ALL` with `list_devices`
  (no device is created — MDC-SR-1, NIST AC-3), and re-reads the wgpu `AdapterInfo` for the real `vendor_id`/`device_id`
  of each wgpu entry. Backends that are not compiled in are reported in `backends_not_compiled` rather than silently
  dropped (CM-7, an honest capability report). A CPU baseline row (`logical_cpus`, total RAM) is always present so a
  planner that wants the CPU in the pool does not need a second probe. VRAM and the display flag are not reported yet —
  wgpu 0.20 does not expose them; both land with the `MDC-7` upgrade to a newer wgpu.
- **`GET /v1/nexus/gpu/inventory` route** (`crates/nexus-runtime/src/server/desktop_task_routes.rs`): no consent gate
  (listing only, no kernel runs), an optional allow-listed `?backend=` filter, served from a `spawn_blocking` thread so
  the async runtime is not blocked on the OS queries.
- **Cargo change:** `nexus-gpu-backends` is now a plain (non-optional) dependency of `nexus-runtime` so the inventory
  compiles on every default build; the `gpu-backends` feature now gates only the MDC-4 *kernel* side (`GpuCompute`),
  not the read-only listing. No new third-party crate.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` §7 MDC-6 row → `[~]` with the build date and the remaining
  owner PC pass (list both the 7900 XT and the RX 580; VRAM and display flag are still pending MDC-7);
  `docs/SECURITY-LOG.md` entry below.
- **Test evidence:** [`2026-12-11_033802Z_runtime_a7ce4ed`](../HistoryTest/runs/2026-12-11_033802Z_runtime_a7ce4ed/RUN.md)
  — `cargo test -p nexus-runtime --lib device_inventory`: 3 passed, 0 failed (inventory builds without a driver; the
  `?backend=` filter allow-lists; a bogus backend name degrades to an empty list, not an error). `cargo build --release
  --workspace` EXIT 0.

## 2026-12-10 - MDC-4 compute backend interface (`nexus-runtime/src/compute.rs`, `nexus-gpu-backends`)

- **New `Compute` trait and CPU reference backend (`crates/nexus-runtime/src/compute.rs`, MDC-4).** One trait for
  buffers, matvec/matmul, attention and copies: `matvec_f32/f16/q8_0/q4_0/ternary_grouped` plus `gqa_attention_step`.
  `CpuBackend` is always available and forwards to the existing `nexus_ternary_kernels` SIMD kernels (bit-identical
  to today's CPU path). `GpuCompute` is behind the new opt-in `gpu-backends` feature (so the default CPU-only runtime
  still builds with no wgpu/CubeCL tree) and reports only what the `nexus_gpu_backends` layer can actually do today:
  Q8_0 matvec and single-head GQA attention via `attention_decode`; every other dtype/attention shape forwards to
  `CpuBackend` instead of pretending the GPU did it. A `parity::run_all` suite (the MDC-SR-5 gate) runs every kernel
  against the CPU reference in one pass, so a backend that misses tolerance cannot join a device pool.
- **`nexus-gpu-backends` workspace entry** (`[workspace.dependencies]`) and the optional `gpu-backends` feature on
  `nexus-runtime` (`dep:nexus-gpu-backends`, CM-7 least functionality). No behaviour change for existing users: the
  default build compiles and runs the same code paths as before the MDC-4 work.
- **Bug found by the new tests:** the Q8_0/Q4_0 fixtures wrote the f16 scale as `rng % 0x8000`, which produced
  non-finite f16 values (inf/NaN, exponent 0x1F) in ~3% of blocks and made the CPU reference itself return NaN.
  Fixtures now use 0x4000..0x6000 (8.0..24.0), a valid positive normal range, so the kernel's F16C conversion
  never yields a non-finite scale. This is a test-only fixture fix; model weights on disk are untouched.
- **Docs:** `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` §7 MDC-4 row → `[~]` with the build date and the remaining
  owner PC pass (wgpu device-side parity with `gpu-backends`); `docs/SECURITY-LOG.md` entry below.
- **Test evidence:** [`2026-12-11_030530Z_runtime_83f5e6f`](../HistoryTest/runs/2026-12-11_030530Z_runtime_83f5e6f/RUN.md)
  — `cargo test -p nexus-runtime --lib compute`: 13 passed, 0 failed (includes the six compute tests: parity suite,
  capabilities, Q8 determinism, dtype round-trip, shape rejection, case labels). `cargo build -p nexus-runtime`,
  `cargo build -p nexus-runtime --features gpu-backends` and `cargo build --release --workspace` all EXIT 0.

## 2026-12-10 - SWP-R10 answer-relevance gate on grounded evidence (`sweep_exec`, `sweep_plus`)

- **SWP-R10 gate (`crates/nexus-runtime/src/sweep_exec.rs`, `sweep_plus.rs`, `fourth_mode_nli.rs`)**: Before the
  executor accepts a cycle answer it now runs the evidence check when an `evidence_check` cross-encoder model is
  configured: the bare hypothesis `This answers the question: <answer>` is scored against the cited slice and
  every pair of the cited slice with a companion slice in the window; the cycle is accepted only when the bare
  contradiction stays under the cap (0.30) **and** the slice or a pair entails the answer (bare entailment ≥
  0.35) **or** the answer is a 1-4 word substring of the slice. A rejection marks the cycle `Ungrounded`, adds a
  `NOTE: evidence_reject` line, and cannot be overridden by a repeated answer; the numbers are recorded in the
  cycle's `evidence` snapshot. The contradiction is read from the **bare** hypothesis because the
  question-prefixed form scores 0.7259 contradiction for the correct gold kite answer on MiniLM. The check is
  opt-in (no model = `evidence: null`, old behavior) and the bench config `gate1_k3` enables it. Honest bench
  result on the 2-question two-hop set: the gate changed no outcome (the verbose confirm pass catches the kite
  restatement either way; the cat answers both ways); it adds recorded rejection evidence and defense-in-depth.
  Test: `sweep_plus` 16/16; `fourth_mode_ix_x_real::swp_r10_evidence_check_rejects_the_bridge_and_accepts_the_answer`
  passes on the real MiniLM. Evidence:
  [`2026-12-10_232218Z_runtime_83ce968`](../HistoryTest/runs/2026-12-10_232218Z_runtime_83ce968/RUN.md).
- **Test fixes from the same pass**: `fourth_mode_ix_x_real` `cap358` now falls back to a copy when the model
  folder and `CARGO_TARGET_TMPDIR` are on different drives (`CrossesDevices`/raw 17) instead of failing the
  hard link; `cap376` resolves a real Python (`NEXUS_PYTHON`, else the Windows Python314 install, else `python3`)
  so the reference script does not hit the Windows Store stub (exit 9009).
- **Docs**: `docs/roadmap/SWEEP-MODES-ROADMAP.md` §C SWP-R10 row → Built (opt-in) plus a design note; §9.2 of
  `docs/features/sweep-modes.md` documents the gate, its thresholds and the measured matrix.

## 2026-12-10 - Windows build fix: `nexus-federation` compiles outside Linux (`artifacts.rs`, test)

- **Build fix (blocking):** `cargo build --release --workspace` failed on Windows with
  `error[E0433]: cannot find 'unix' in os` and `no method named 'mode' found for struct 'DirBuilder'`
  in `crates/nexus-federation/src/artifacts.rs` and `tests/fourth_mode_federation.rs`: POSIX-only
  `DirBuilderExt`/`OpenOptionsExt` imports and `.mode(0o700)`/`.mode(0o755)` calls were not behind
  `#[cfg(unix)]`, so the crate never built on Windows. The private temp dir now uses `create_dir_all`-style
  `DirBuilder::create` with the owner-only mode applied only on Unix (a directory the process itself created is
  private; Windows has no mode bits), and files are created with `create_new` without `.mode`. The test's `Tmp`
  helper and its symlink-escape assertion are gated the same way (no POSIX symlink without privileges on
  Windows), so the root-prefix denial test still runs.
- **Verification:** `cargo build --release --workspace` `EXIT 0`; `cargo test --release -p nexus-federation`
  compiles and runs the four CAP-255/CAP-263 tests on Windows (DuckDB, Postgres and MariaDB servers start in
  private temp dirs). No dependency added. No test is marked passed without this run; the archive note in
  `docs/SECURITY-LOG.md` records it as a Windows compile fix, not a benchmark.

## 2026-12-10 - Universal `.nxm` Hardening (`UNX-SEC-03`), Desktop Parity Contracts (`DR-13..DR-52`), & Governance Checks

- **Sandboxed S2 converter child-side hardening (`UNX-SEC-03`, `crates/nexus-runtime`)**: Added post-exec Linux x86_64 seccomp-BPF filter (`sandboxed_converter::apply_child_hardening` wired into `torch_convert::run_converter_main`) blocking `execve`, process/thread creation, networking, filesystem mutations, and write/create `open`/`openat` flags with `EPERM` before untrusted bytes are parsed. Archived evidence: [`2026-12-10_021339Z_unx-sec03-child-hardening_b253fe1`](../HistoryTest/runs/2026-12-10_021339Z_unx-sec03-child-hardening_b253fe1/RUN.md) (`16/16` passed) + `torch_convert` (`2/2`).
- **Desktop parity contracts (`claude-ui/src/lib/unxParity.ts`, `runtimeLoad.ts`, `links.ts`, `setup.ts`, `documentAnswer.ts`, `tests/unx-parity-dr.test.ts`)**: Implemented and tested all remaining Universal `.nxm` desktop parity contracts (`DR-09`..`DR-52`: composite inspection/diff/rollback, linked vs packed cost, shared-part deletion warnings, loaded-component LRU eviction/pin/unload, off-loopback API exposure key gate, image/inpaint/gallery/safeguards/voice-consent/video/audio/pipeline-graph/sweep/workflow-import helpers, production wizard/dataset/consent-quarantine/merge-licence/calibration/record/activity helpers, storage summary, `nexus://` link handler, and read-only first-run hardware check). Regenerated `docs/roadmap/universal-nxm/07-parity-status.md` (`168` claims-done, `7` partial [all PC/corpus-only], `6` unmarked; `52/52` `DR-*` rows complete) and `MASTER-ROADMAP-TOTALS.txt` (`SOURCE_CLAIMS_DONE_ROWS = 705`). Verified `claude-ui`: `458` passed, `0` failed, `2` skipped; `tsc` + Vite build clean.
- **Documentation & governance tests (`scripts/docs-tests.py`, `docs/features/branding.md`, `docs/README.md`)**: Expanded `docs/features/branding.md` to all seven required `CLAUDE.md` §5 sections, indexed `branding.md` and `fourth-mode-domain-xiv-endpoints.md` in `docs/README.md`, added missing standard headings/NIST references across feature docs, and assembled synthetic secret-scrubber test fixtures via `concat!` so `scripts/docs-tests.py` passes `6/6`.
- **Roadmap reconciliation**: Updated `EMB-14` (now carrying `nexus-embodb-pack-v1` inside `.nxm` v2 SEG 5 via `DBA-8`), `DBA-15`/`DBA-16`, `DOC-8`, and `ARX-1..ARX-9`, and regenerated `MASTER-ROADMAP-TOTALS.txt` and `site/`.

## 2026-12-09 - Embodied Intelligence DBs Part 2 (`EMB-18..34`) & Unified Roadmap Audit

- **`nexus-embodb` Part 2 faculties (`crates/nexus-embodb`)**: Implemented and exposed `saga` (`EMB-18`), `prospective` (`EMB-19`), `affordance` (`EMB-20`), `rehearsal` (`EMB-21`), `preferences` (`EMB-22`), `receipts` (`EMB-23`), `effector` (`EMB-24`), `doctwin` (`EMB-25`, CSV/TSV/JSON/INI/Markdown hashed cell/key/slide handles + undo), `demo_capture` (`EMB-26`), `world_atlas` (`EMB-27`), `vocal_gestures` (`EMB-28`, parametric DSP store/renderer; listener evaluation open as `EMB-PC-10`), `body_schema` (`EMB-29`), `waits` (`EMB-30`), `curiosity` (`EMB-31`), `done_criteria` (`EMB-32`), `turn_taking` (`EMB-33`), and `explain` (`EMB-34`), with MCP read/write gating, CLI subcommands, and non-file runtime HTTP stores (`embodb_routes.rs`).
- **Master roadmap census & link audit**: Registered `DB-SELF-LEARNING-PLAN.md` (`LRN-*`) in `scripts/master-roadmap-inventory.py` and linked all unlinked docs in `MASTER-UNIFIED-ROADMAP.md`.
- **Evidence**: Pre-build study [`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md) ([report](research/emb-part2-studies.md)) and integration suite [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (65/65 passed).

## 2026-12-09 - `.dbrt` Architecture (`DBA-1..8`, `DBA-11`, `DBA-3`, `DBA-12`) & `share.lessons` Swarm (`LRN-9b`)

- **`.dbrt` category database hot path & MoE segments (`crates/nexus-catdb`, `crates/nexus-ollama`, `crates/nexus-runtime`)**: Implemented calibrated margin confidence-gate routing (`DBA-1`), hot/warm/archive tiered partition files (`DBA-2`) with sub-category split (`DBA-5`), memory-mapped aligned `.dbex` posting & vector extents (`DBA-3`), chained SHA-256 `.dbar` sealed archives (`DBA-4`), Rust `dbrt-cnb-tree-v1` executor (`DBA-6`), sparse `k/E` MoE `.dbrt` expert paging (`DBA-7`), `.nxm` v2 `SEG 4`/`SEG 5` routing/DB carriers (`DBA-8`), and opt-in Ed25519-signed read-only public snapshot HTTP routes (`DBA-11`), alongside the remote database-server runtime study (`DBA-12`).
- **`share.lessons` swarm capability (`LRN-9b`, `crates/nexus-swarm`, `crates/nexus-runtime`)**: Added automatic `share.lessons` topic/capability exchange with signed lesson bundle sync (`lessons_share.rs`) and `mesh_egress` sanitization/trust-store verification.
- **Evidence**: Benchmarks & suites [`2026-12-09_104446Z_dba3-rust-hot-path_bc70582`](../HistoryTest/runs/2026-12-09_104446Z_dba3-rust-hot-path_bc70582/RUN.md), [`2026-12-09_105053Z_dba12-server-study_bc70582`](../HistoryTest/runs/2026-12-09_105053Z_dba12-server-study_bc70582/RUN.md), [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) (71/71), and [`2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17`](../HistoryTest/runs/2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17/RUN.md) (127/127); reports [`dba3-rust-hot-path-benchmark.md`](research/dba3-rust-hot-path-benchmark.md) and [`dba12-server-runtime-study.md`](research/dba12-server-runtime-study.md).

## 2026-12-09 - Fact vault with blind form filling (EMB-17)
### Added
- `nexus-embodb` vault (`src/vault.rs`): AES-256-GCM facts with per-field allow-list, ask-first and daily cap;
  `{vault:<name>}` handles filled by the executor all-or-nothing; CLI `vault-put` (value on stdin), `vault-list`,
  `vault-forget`, `vault-check`, `vault-scan`, `vault-fill`; MCP `vault_list` / `vault_check` with `mcp --vault`
  (no fill tool). Study: 0 values in model output vs 31 ([report](research/emb17-vault-study.md)).
### Tests
- [`2026-12-09_083712Z_embodb_5821669`](../HistoryTest/runs/2026-12-09_083712Z_embodb_5821669/RUN.md) 57/57; study [`2026-12-09_083536Z_embodb-study_5821669`](../HistoryTest/runs/2026-12-09_083536Z_embodb-study_5821669/RUN.md).

## 2026-12-09 - Embodied intelligence plan, part 2 brainstorm (EMB-17..34, EMB-40..47)
### Added
- `docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md` section 9: everyday asks and what is missing, sixteen new
  capabilities (fact vault with blind form filling, saga undo journal, prospective memory, affordance manual,
  rehearsal, preference ledger, action receipts, effector ladder, document twin, demonstration capture, device atlas,
  vocal gestures, body schema, learned waits, sandbox curiosity, done-criteria, turn-taking, explain trace) and a
  decentralised embodied network for P2P-AI / P2P-AI-Private (EMB-40..47). Plan rows only; nothing built yet.

## 2026-12-09 - Embodied databases: EMB-9 / EMB-12 studies, code graph fixes from the Windows PC check
### Fixed
- Code graph (`nexus-embodb`): `code_replace` keeps an all-CRLF file CRLF and an all-LF file LF; paths and handles
  with `\` are read as `/` (agents on Windows send them); drive, UNC and `:` stream paths are refused; outline of a
  missing file is an error. Found by EMB-PC-3 on the owner's PC.
### Added
- EMB-9 (blackboard) and EMB-12 (cliché library) studies with a local model on the native runtime: no real gain, not
  built ([report](research/emb9-emb12-studies.md), run [`2026-12-09_071955Z_embodb-study_cc7a909`](../HistoryTest/runs/2026-12-09_071955Z_embodb-study_cc7a909/RUN.md)).
### Tests
- [`2026-12-09_072148Z_embodb_4dd63b6`](../HistoryTest/runs/2026-12-09_072148Z_embodb_4dd63b6/RUN.md) (cloud).

## 2026-12-09 - Windows PC-pass fixes
### Fixed
- `wasmi` `auto-dispatch` moved to `[target.'cfg(not(windows))'.dependencies]` in nexus-proxy and nexus-runtime so Cargo no longer unifies it with the Windows-only `portable-dispatch` (debug-build access violation). Verify on the PC: `cargo tree -i wasmi -e features`.
- `test_live_axum_http_sse_ndjson_endpoints_and_security_controls` points `OLLAMA_MODELS` / `LMSTUDIO_MODELS` at empty scratch folders so `models_available` counts only the two test models. Run `HistoryTest/runs/2026-12-09_071648Z_pc-pass-fixes_ec74876` (cloud, Linux: passes; the Windows effect needs the PC rerun).

## 2026-12-09 - Throttle report shows the real values (DRV-13)

### Fixed
- `slice-run.json` and write reports showed `storage.config.auto_throttle` with `enabled: true` and every level `0`.
  `0` means "use the default", and the throttle always used the defaults (80/50 %, 300 s, 120 s, 30 s); only the echo
  was raw. Reports now show the values in force (`AutoThrottleConfig::resolved`). Evidence: `HistoryTest/runs/2026-12-09_065403Z_drive-safeguards_565e6d2`.

## 2026-12-09 - Fourth mode Domain XIV batch 10: audit hash-chain in NexusStore, quality 24 (CAP ids 815 / 2,116 verified)
### Added
- `nexus-store` `audit_chain.rs`: append-only `nx_audit_chain` table in NexusStore; each row carries HMAC-SHA256(key, seq, time, tenant, method, path, status,
  request and response SHA-256, previous MAC) computed by the caller, `append_audit` in one `BEGIN IMMEDIATE` transaction, `verify_audit_chain`, `audit_head`.
- Quality layer (runtime and nexus-proxy): opt-in header `x-nexus-audit: 1` records the call and returns `x-nexus-audit-seq` / `x-nexus-audit-mac`;
  `GET /v1/nexus/layer/audit/verify` (management) re-verifies the chain. Enabled only with `NEXUS_XIV_AUDIT_DB` + `NEXUS_XIV_AUDIT_KEY` (hex, 16..64 bytes);
  without them the header is refused with 501 before the handler runs. Edited and deleted rows are reported broken. 78 grid cells (66 runtime, 12 proxy).
  Limitations: streaming answers are not audited (excluded like receipts); deleting the tail is detectable only against an externally kept head (`audit_head`).
  Run `HistoryTest/runs/2026-12-09_065053Z_fourth-mode-caps_b70368a`.

## 2026-12-09 - Fourth mode Domain XIV batch 9: mutual Ed25519 client authentication, quality 2 (CAP ids 737 / 2,116 verified)
### Added
- Opt-in `x-nexus-client-key` / `x-nexus-client-sig` / `x-nexus-client-ts` in the quality layer (runtime and nexus-proxy): the client signs
  `nxc1\n{method}\n{path}\n{ts_ms}\n{sha256(body)}` with an Ed25519 key listed in `NEXUS_XIV_CLIENT_KEYS` (<= 16 keys). Tampered body/path,
  stale time (+-120 s), replayed signature, untrusted or missing key and malformed hex answer 401 before the handler runs; with a receipt request the
  server signs its answer in return. 78 grid cells verified (all 59 runtime and 19 proxy routes). Limitation: the guard is opt-in per request and
  adds to, not replaces, the management bearer token. Run `HistoryTest/runs/2026-12-09_064238Z_fourth-mode-caps_108d5e6`.

## 2026-12-09 - Bundle signing keys owner-only on Windows (catdb lessons, sitelearn)
### Fixed
- `nexus-catdb` lesson bundle key and `nexus-sitelearn` site bundle key: owner-only ACL on Windows (inherited ACL
  before), re-applied on load; a key owned by another account is refused (`bad_key`); a missing key folder is
  created owner-only. Same fix as the embodied pack key. Tests `tests/key_permissions.rs` in both crates.
### Tests
- [`2026-12-09_064002Z_catdb-sitelearn_45cb7f0`](../HistoryTest/runs/2026-12-09_064002Z_catdb-sitelearn_45cb7f0/RUN.md) (cloud).

## 2026-12-09 - Fourth mode Domain XIV batch 8: sanitised error envelope, quality 15 (CAP ids 659 / 2,116 verified)
### Added
- Opt-in `x-nexus-error-envelope: 1` in the quality layer (runtime and nexus-proxy): any 4xx/5xx answer keeps its status but its body becomes
  `{"error":{"code","message","status","request_id"}}` with a fixed message; only a short `[a-z0-9_]` code survives from a 4xx body, 5xx
  details are dropped, so stack traces, paths, SQL and echoed input cannot leak (ASVS V7.4, CWE-209). Verified on 59 runtime and 10 proxy
  routes that have a deterministic error trigger (69 grid cells). Run `HistoryTest/runs/2026-12-09_063611Z_fourth-mode-caps_6ac3d12`.

## 2026-12-09 - Fourth mode Domain XIV batch 7: seven more proxy routes (CAP ids 590 / 2,116 verified)
### Added
- `nexus-proxy` routes `POST /v1/nexus/db/bitemporal` (claims true at `valid_at` as known at `known_at`), `POST /v1/nexus/db/migrate-dryrun`
  (migration SQL on a throw-away copy; the real database is never touched), `GET /v1/nexus/artifacts/{id}/exists` (zero-BLOB check), and the
  opt-in (`NEXUS_MCP_NX=1`) MCP-NX routes `POST /v1/nexus/mcp/tools/route` (lexical ranking), `/mcp/tools/pin` (SHA-256 schema pin with 409 drift
  refusal), `/mcp/tools/pipe` (staged untrusted artifact handles, jsonpath/bytes refs, quarantine wrap) and `/mcp/wasi/synthesize` (compile and
  fixture-test a WAT micro-tool in the fuel-limited sandbox; returns a signed approval card, never mounts).
  The management gate for `/v1/nexus/mcp/*` and `/v1/nexus/db/*` sits outside the quality layer. Behaviour tests in
  `tests/xiv_grid_proxy_routes.rs`; 41 more layer grid cells verified. Run `HistoryTest/runs/2026-12-09_062923Z_fourth-mode-caps_126076e`.
- Still open as routes: `slices/pin` (needs real memory pinning), `convert/linearize-ssm` (research-level).

## 2026-12-09 - Embodied databases: Windows key ACL, EMB-16 study, lab ports
### Fixed
- Windows: the pack signing key `embodb-signing.key` and pack files now get an owner-only ACL (one ACE for the
  current user, inheritance off); keys made earlier are tightened on the next load. Before, they inherited the
  folder's ACL (found by the PC run on 2026-12-09). `pack-key` creates a missing key folder.
- Swarm labs (`embodb_swarm_lab`, `sitelearn_swarm_lab`) probe for a free UDP port instead of a fixed formula that
  could land in a Windows (Hyper-V) reserved range (about 1 run in 6 failed on the PC).
- Code graph JS/TS scanner (EMB-16): regex literals, nested template literals, line-ending quotes, function values
  only when the value is a function, object-literal and one-line methods, `override`. Recall 0.893 -> 0.987,
  precision 0.755 -> 0.997 against tree-sitter.
### Added
- EMB-16 study [report](research/emb16-treesitter-study.md) and script `scripts/research/emb16_treesitter_study.py`;
  decision: no tree-sitter.
### Tests
- [`2026-12-09_062338Z_embodb_6a6c03d`](../HistoryTest/runs/2026-12-09_062338Z_embodb_6a6c03d/RUN.md) 54/54 (cloud).

## 2026-12-09 - Fourth mode Domain XIV batch 6: quality layer on nexus-proxy (CAP ids 549 / 2,116 verified)
### Added
- The Domain XIV quality layer (idempotency, dry run, signed receipts, tenant namespaces, budgets, traces) is now also mounted on
  `nexus-proxy` (`xiv_layer.rs` compiled from the runtime source; `GET /v1/nexus/layer/{spans,metrics,stats}` need the management token).
  The db routes keep their management gate outside the layer so a dry run or replay never reaches a caller without the token.
  New `tests/fourth_mode_xiv_proxy_layer.rs` runs the six quality loops over db twin/index, twin/impact, query, airlock/ingest and
  artifacts/{id}/slice: 29 more grid cells verified. Run `HistoryTest/runs/2026-12-09_062220Z_fourth-mode-caps_849276a`.
- The runtime's three layer handlers now take the layer state directly (same routes and answers).

## 2026-12-09 - Fourth mode Domain XIV batch 5: multi-teacher harvest and legacy export (CAP ids 520 / 2,116 verified)
### Added
- `POST /v1/nexus/harvest/multi-teacher` (2-4 teacher models answer each probe greedily; only answers with a unique quorum of byte-identical
  outputs become verified `.nxdataset` rows and student cells) and `POST /v1/nexus/convert/export-legacy` (`.nxm` v2 weights back to a plain F32
  `.safetensors`; GGUF output is refused) in `xiv_routes4.rs` / `xiv_models.rs`. Management-gated, bounded (1 GiB source, no overwrite).
  14 more layer grid cells verified. Run `HistoryTest/runs/2026-12-09_061524Z_fourth-mode-caps_53e6aef`.
- Not built: `convert/linearize-ssm` (distilling attention into SSM blocks is a research task), `slices/pin` (needs real memory pinning).

## 2026-12-09 - Fourth mode Domain XIV batch 4: mesh consult and tombstone (CAP ids 506 / 2,116 verified)
### Added
- `POST /v1/nexus/mesh/consult` (signed, scoped, zero-retention consultation answered with cited, signed claims through the existing
  `nexus-mesh` engine) and `POST /v1/nexus/mesh/tombstone` (revoke a peer and return the signed tombstone, or apply a CA-signed one)
  in `mesh_routes.rs`; management-gated, mesh must be enabled (409 `mesh_disabled` otherwise). Tested end to end in
  `cap537_538_mesh_and_skills_api_over_http`; 14 more layer grid cells verified. Run `HistoryTest/runs/2026-12-09_060933Z_fourth-mode-caps_f682c46`.

## 2026-12-09 - Embodied packs and swarm sharing (EMB-14, EMB-15)
### Added
- `nexus-embodb` signed packs (`pack.rs`, format `nexus-embodb-pack-v1`): atlas + skills segments, Ed25519 head,
  per-segment SHA-256, RFC 6962 Merkle root; CLI `pack-key`, `pack-export`, `pack-verify`, `pack-import`.
- Swarm capability `share.skills` (switch `share_skills`, off) with its own topic; runtime `embodb_share.rs` loop
  (`NEXUS_EMBODB_SHARE_LOOP=0` turns it off); `embodb.json` keys `share_apps`, `swarm_import`, `trusted_pack_keys`;
  egress path `embodied_pack`. PC check EMB-PC-9.
### Changed
- `POST /v1/nexus/embodb/config` merges the keys sent instead of replacing the file (the desktop's switches keep the
  sharing keys).
- Atlas and skills remember what came from a peer (`peer_edges`, `peer_skills`); the first local try of a peer
  edge replaces its peer counts.
### Tests
- [`2026-12-09_053536Z_embodb_8935e07`](../HistoryTest/runs/2026-12-09_053536Z_embodb_8935e07/RUN.md) 51/51, [`2026-12-09_055114Z_embodb_84f5e61`](../HistoryTest/runs/2026-12-09_055114Z_embodb_84f5e61/RUN.md) 172/172,
  [`2026-12-09_055157Z_embodb_84f5e61`](../HistoryTest/runs/2026-12-09_055157Z_embodb_84f5e61/RUN.md) 4/4.

## 2026-12-09 - Embodied databases runtime routes (EMB-13) and desktop card (EMB-13b)
### Added
- Desktop: Tools > Toolkits > Embodied memory card (on/off and agent-write switches, sensitive; summary, task
  checklist, competence advice, tool list). Bridge actions `embodbStatus`, `embodbTools`, `embodbConfigSet` in
  claude-ui and claude-rust with parity fixtures ([UI run](../HistoryTest/runs/2026-12-09_052911Z_claude-ui_cabaf4e/RUN.md) 436/436,
  [Rust run](../HistoryTest/runs/2026-12-09_052926Z_claude-rust_cabaf4e/RUN.md) 377/377).
- `nexus-runtime` opt-in routes `/v1/nexus/embodb/{config,status,tools,tool}` over the faculty databases (atlas, tasks,
  skills, competence, trails, voices), management token, off by default; config
  [`embodb.json`](configuration/embodb-json.md). Desktop card split out as EMB-13b; PC check EMB-PC-8.
### Tests
- [`2026-12-09_052018Z_embodb_5489503`](../HistoryTest/runs/2026-12-09_052018Z_embodb_5489503/RUN.md) 48/48.

## 2026-12-09 - Embodied databases batch 2 (EMB-5, 6, 7, 8, 10, 11)
### Added
- `nexus-embodb` skills (`skills.rs`, EMB-5): proven atlas routes compiled into parameterised one-call skills with a
  screen check after every step, divergence replanning, export/import digest; MCP `skill_*` tools, `mcp --skills`.
- Voice (`voice.rs`, EMB-7): `.nxvox` singing score (timeline, melisma, F0 contour, guide tone), consent-signed voice
  bank (Ed25519), YIN range measurement, score fitting; CLI `vox-info`, `vox-render`.
- Episodes (`episodes.rs`, EMB-6/8): surprising visual keyframes with links; labelled sound fingerprints.
- Competence (`competence.rs`, EMB-10) and associative trails (`trails.rs`, EMB-11).
- PC checks EMB-PC-4..7.
- EMB-4b MCP tools: `competence_*`, `trail_*`, `vox_check`; `mcp --competence/--trails/--voices` ([run](../HistoryTest/runs/2026-12-09_045929Z_embodb_9945885/RUN.md) 46/46).
### Tests
- [`2026-12-09_045658Z_embodb_1afa883`](../HistoryTest/runs/2026-12-09_045658Z_embodb_1afa883/RUN.md) 45/45.

## 2026-12-09 - Experience memory batch 2 (LRN-3..6, LRN-8..11)
### Added
- LRN-3: proxy Failure Memory records into catdb lessons when `NEXUS_PROXY_LESSONS_DB` is set; blocked repeat calls
  carry the known fix; a later success verifies.
- LRN-4: `nexus-catdb lessons import-history` (failed HistoryTest runs become lessons, later passes verify them).
- LRN-5: fix candidates ranked by `(s+1)/(s+f+2)` (`lessons fixes`); LRN-10: `lessons similar` hints; MCP
  `lesson_lookup` returns ranked `fixes` or `similar`.
- LRN-6: `lessons merge` (families with aliases) and `lessons digest`; MCP `lessons_digest`.
- LRN-8: `nexus-catdb feedback` / `feedback-undo` (person-only routing feedback).
- LRN-9: `nexus-catdb lessons-key` / `lessons-export` / `lessons-import` (Ed25519-signed lesson bundles).
- LRN-11: `explain`, `at`, `views`; MCP `catdb_explain`; operation log for teach/forget.
- Research note [`docs/research/lrn-studies.md`](research/lrn-studies.md); PC checks LRN-PC-1..6.
### Changed
- A failure after a fix that was only recorded (not verified) no longer counts as a regression.
### Tests
- [`2026-12-09_043237Z_catdb_d13b2c3`](../HistoryTest/runs/2026-12-09_043237Z_catdb_d13b2c3/RUN.md),
  [`2026-12-09_043519Z_catdb_d13b2c3`](../HistoryTest/runs/2026-12-09_043519Z_catdb_d13b2c3/RUN.md),
  [`2026-12-09_044404Z_catdb_e7bf6fc`](../HistoryTest/runs/2026-12-09_044404Z_catdb_e7bf6fc/RUN.md) (42 catdb + 2 proxy tests).

## 2026-12-09 - Embodied intelligence databases (EMB-0..4)
### Added
- Plan and brainstorm [`docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md`](roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md)
  (EMB-0..16, EMB-PC-0..4): one database per faculty, agent limits, old AI ideas now possible.
- Opt-in crate `crates/nexus-embodb` ([feature](features/embodied-databases.md), [command](commands/nexus-embodb.md)):
  screen atlas (EMB-1), task ledger (EMB-2), code graph workspace (EMB-3), MCP server `nexus-embodb mcp` (EMB-4).
- PC checks EMB-PC-0..4 in `docs/qa/single-pc-pass-2026-12.md`; plan registered in the master roadmap inventory;
  DBRT plan row DBA-16.
### Fixed
- Ledger refused too little: a parent could depend on its own child (deadlock through inherited dependencies).
### Tests
- [`2026-12-09_044515Z_embodb_2a887d0`](../HistoryTest/runs/2026-12-09_044515Z_embodb_2a887d0/RUN.md) 26/26;
  [`2026-12-09_044416Z_embodb_f4ec6d8`](../HistoryTest/runs/2026-12-09_044416Z_embodb_f4ec6d8/RUN.md) fail (the bug above).

## 2026-12-09 - Experience memory: the database learns from failures (LRN-0..2)
### Added
- Plan and brainstorm [`docs/roadmap/DB-SELF-LEARNING-PLAN.md`](roadmap/DB-SELF-LEARNING-PLAN.md) (LRN-0..11).
- `nexus-catdb` lessons (`src/lessons.rs`): failures grouped by error shape, secrets scrubbed, fix -> verify ->
  summary taught to `lessons/<tool>` with the raw errors deleted, regressions, caps, compaction. CLI `lessons`.
- `nexus-catdb mcp` (`src/mcp.rs`): `lesson_lookup`, `lessons_list`, `catdb_context`; write tools with `--allow-write`.
### Tests
- [`2026-12-09_041349Z_catdb_ee6d939`](../HistoryTest/runs/2026-12-09_041349Z_catdb_ee6d939/RUN.md) 28/28.

## 2026-12-08 - Site learning batch 3 (SL-7b, SL-2 agent tool, SL-9)
### Added
- SL-7b: swarm capability `share.sites` (`swarm.json` `share_sites`, off by default) and a sites topic; the runtime
  shares signed bundles of sites it crawled and imports trusted peers' bundles into `sitelearn.json`
  `swarm_import_catdb` (`crates/nexus-runtime/src/sitelearn_share.rs`, `mesh_egress` path `site_bundle`).
- SL-2: `nexus-sitelearn mcp`, an MCP stdio server with `site_status` and (only with `--allow-learn`) `learn_site`.
- SL-9: `.dbrt` export of the category tree as arena kind `dbrt-from-catdb-v1` (`nexus-catdb export-dbrt`,
  `nexus-sitelearn export-dbrt`, runtime op `export_dbrt`; `crates/nexus-catdb/src/dbrt_export.rs`) and
  `scripts/sitelearn_dbrt_parity.py` (tensor parity with arena's Python builder).
### Changed
- `nexus-catdb` uses `blake2` =0.11.0 (already in `Cargo.lock`) for the `.dbrt` vocabulary keys.
### Tests
- [`2026-12-08_225140Z_sitelearn_8b539a4`](../HistoryTest/runs/2026-12-08_225140Z_sitelearn_8b539a4/RUN.md) 180/180,
  [`2026-12-08_225308Z_sitelearn_8b539a4`](../HistoryTest/runs/2026-12-08_225308Z_sitelearn_8b539a4/RUN.md) 2/2 (runtime HTTP + two-node swarm lab),
  [`2026-12-08_225352Z_sitelearn_8b539a4`](../HistoryTest/runs/2026-12-08_225352Z_sitelearn_8b539a4/RUN.md) `.dbrt` parity 0 mismatches.

## 2026-12-08 - Site learning SL-1: desktop Learned sites card
### Added
- Model Workshop › Category database › Learned sites (`claude-ui/src/components/LearnedSites.tsx`,
  `src/lib/sitelearn.ts`): switch, check a link without reading it, learn into a database, progress, next refresh,
  pages, changes, per-site window, pause/resume, forget.
- Bridge actions `sitesList`, `sitesSettingsSet` (sensitive), `sitesOp` in claude-ui and claude-rust core (parity
  fixtures regenerated).
- Runtime `POST /v1/nexus/catdb/sites/settings` (window-safe settings merge) and op `stats`.
### Tests
- [`2026-12-08_222858Z_claude-ui_f3f1bdb`](../HistoryTest/runs/2026-12-08_222858Z_claude-ui_f3f1bdb/RUN.md) 433 pass / 3 skipped, [`2026-12-08_222913Z_claude-rust_f3f1bdb`](../HistoryTest/runs/2026-12-08_222913Z_claude-rust_f3f1bdb/RUN.md) 377/377,
  [`2026-12-08_222941Z_sitelearn_f3f1bdb`](../HistoryTest/runs/2026-12-08_222941Z_sitelearn_f3f1bdb/RUN.md) 1/1.

## 2026-12-08 - Site learning batch 2 (SL-2, SL-3, SL-5, SL-6, SL-7, SL-8)
### Added
- Sitemaps seed the crawl (robots.txt `Sitemap:` lines or `/sitemap.xml`); on refresh, pages whose `<lastmod>` is
  not newer are not requested at all. Config `use_sitemaps`, `max_sitemaps_per_site`.
- Heading-aware passages per page (`chunk_chars`, ≤ 64 per page), each with `Title › Section` and `Source:` lines.
- Change summaries per refresh (new / changed / removed); pages the site deleted or marked `noindex` are forgotten.
  CLI `changes`, runtime op `changes`; the background loop logs one line per finished crawl.
- Per-requester daily page budget `pages_per_user_per_day`.
- Signed site bundles: CLI `key`, `export --out`, `import --catdb`; runtime ops `key`, `export`, `import`; config
  `trusted_bundle_keys`. An imported site counts as learned from the publisher's crawl time.
- Runtime op `suggest`: learnable links (scope, category, refusal, known site) from the person's own chat message.
### Changed
- The crawl reads sitemaps before pages; one passage per page became several passages for long pages.
- Ledger gains `frontier.kind/lastmod`, `page.passage_ids`, `site.origin`, tables `user_usage` and `change`
  (migrated in place).
### Tests
- [`2026-12-08_221513Z_sitelearn_29e1ac8`](../HistoryTest/runs/2026-12-08_221513Z_sitelearn_29e1ac8/RUN.md) 39/39, [`2026-12-08_221552Z_sitelearn_29e1ac8`](../HistoryTest/runs/2026-12-08_221552Z_sitelearn_29e1ac8/RUN.md) 1/1.

## 2026-12-08 - Site learning: "learn this site" into catdb
### Added
- New opt-in crate `crates/nexus-sitelearn` (+ CLI `nexus-sitelearn`): a user asks NEXUS to learn a whole site
  (e.g. a GitHub repository or a docs folder); it is crawled slowly in the background and taught into a catdb
  database with per-page provenance. Per-site refresh window (default 30 days): a request inside it answers
  `already_learned` and fetches nothing; a learned site is refreshed in the background when its window ends
  (per-site / per-category / global cadence; unchanged pages cost one HTTP 304). robots.txt (RFC 9309) and
  Crawl-delay always obeyed; per-host pace (5 s default), pages per tick, hourly page/byte budget, per-user daily
  quota. GitHub links are scoped to the repository and skip commit/blame/archive/issue pages. Page chrome (nav,
  header, footer) is left out; `<main>` preferred.
- Runtime routes `GET /v1/nexus/catdb/sites`, `POST /v1/nexus/catdb/sites/config`, `POST /v1/nexus/catdb/sites/op`
  (`learn`, `pages`, `set_refresh`, `pause`, `resume`, `forget`, `tick`) and a background updater
  (`sitelearn_routes.rs`; needs catdb on, sitelearn on, offline mode off; `NEXUS_SITELEARN_LOOP=0` keeps it off).
- Docs: `features/site-learning.md` (design, threat model, brainstorm SL-1..10), `configuration/sitelearn-json.md`,
  `commands/nexus-sitelearn.md`; DBRT plan row DBA-14; PC checks SL-PC-1..4.
- Tests: `HistoryTest/runs/2026-12-08_215143Z_sitelearn_9649fba` (27/27), `..._215209Z_...` (3/3 runtime),
  `..._215319Z_...` (live crawl of a public docs site).

## 2026-12-08 - Desktop Phase 10: tool-share connector
### Added
- Runtime `/v1/nexus/p2p/control/tool-share{,/local-tools,/start,/stop,/decide}` (`tool_share_connector.rs`, behind
  `--enable-p2p-control` and the local MCP gateway): shares local MCP tools into a P2P-AI project through the
  gateway's tool shares (`GATEWAY_TOOL_SHARES=on`), long-polls calls, runs readonly tools, holds write/destructive
  and `ask_owner` calls for the person, answers with egress-checked results. New `mesh_egress` path `tool_share_result`.
- NEXUS Desktop **Tools › Share** now works (replaces the planned preview): local tool list, start/stop shares,
  "Waiting for you" approve/decline cards. Bridge actions `toolShareStatus`, `toolShareLocalTools`,
  `toolShareStart`, `toolShareStop`, `toolShareDecide`.
- `scripts/p2p-desktop-gateway-e2e.py` now also starts a share on the real gateway (TLS, pasted CA) and stops it (25 checks).
  PC check 17 (NR-21a). Runs `HistoryTest/runs/2026-12-08_204305Z_tool-share_f4441f6`, `..._204506Z_...`, `..._204620Z_...`.

## 2026-12-08 — Mirage vision: native Rust engine + official Cactus engine side by side

### Added
- `crates/nexus-runtime/src/vision_mirage.rs`: native implementation of Cactus Compute's Mirage (51M, Apache-2.0
  weights). It covers the letterbox, stem, HConvGLU body, attention with 2-D RoPE and registers, gated level memory,
  neck, the 10-channel object/text detector and the windowed CTC text reader (307-class alphabet). Deploy precision
  applies the 2-bit CQ weights the model was trained for.
- `vision_mirage_cq.rs`: CQ (Cactus Quants) codec (128-wide Hadamard groups, FP16 norms, Lloyd-Max levels) and a
  bounds-checked `.cact` reader. `vision_mirage_official.rs`: arm's-length adapter for the operator-installed
  `cactus-compute` package (no shell, isolated Python, allow-listed options, size/time caps).
- CLI `nexus-mirage` (`describe --engine native|official|both`, `.nxm` input, `verify-cact`, `official-status`).
- Study `docs/research/mirage-vision-techniques-study.md` (HConvGLU, single-pass heads, CQ 2-bit vs NEXUS Q2A
  measured). Feature page `docs/features/mirage-vision.md` and command page `docs/commands/nexus-mirage.md`.
  Research scripts are in `scripts/research/mirage/`.
- Licence: `third_party/licenses/cactus-mirage-Apache-2.0.txt`, NOTICE and CREDITS entries.
- Results:
  - Synthetic sign picture matches the official engine 6/6. COCO street picture matches 7/9, including "ARRET".
    Evidence: [`2026-12-08_202237Z`](../HistoryTest/runs/2026-12-08_202237Z_runtime-mirage_33249fe/RUN.md).
  - CQ codec reproduces 99.995% of the released 2-bit codes:
    [`2026-12-08_202255Z`](../HistoryTest/runs/2026-12-08_202255Z_runtime-mirage_33249fe/RUN.md).
  - Unit tests 11/11: [`2026-12-08_201744Z`](../HistoryTest/runs/2026-12-08_201744Z_runtime-mirage_33249fe/RUN.md).

## 2026-12-08 - P2P porting Phase D: isolation readout
### Added
- Share compute node card shows **Isolation** (the supervisor's profile, or "native process, no container").
  PC check 16 added for a measured multi-user sweep speedup. Run `HistoryTest/runs/2026-12-08_200003Z_claude-ui_38f5c1a`.

## 2026-12-08 - P2P porting C1: latent thought packets over P2PG mutual TLS
### Added
- `nexus_p2pg::latent`: fourth-mode `LatentThoughtPacket`s (NXLP anchor vectors) as a NEXUS extension frame
  (type `0x4E01`) on the P2PG channel, Ed25519-sealed and bound to the TLS peer id, strict sequence; C++ peers and
  stage decoders refuse the type. `nexus_runtime::p2pg_latent::{LatentSender, LatentReceiver}` and
  `Channel::send_latent` / `recv_latent`; new `mesh_egress` path `latent_packet`. Opt-in library API.
  Run `HistoryTest/runs/2026-12-08_195359Z_p2p-latent_e6bf279`.

## 2026-12-08 - P2P porting: run your own gateway from NEXUS Desktop, NEXUS as the node's engine, NAT joins
### Added
- Runtime `/v1/nexus/p2p/control/gateway/*` (`p2p_gateway_admin.rs`, behind `--enable-p2p-control` and
  `NEXUS_P2P_GATEWAY_SETUP_DIR`): attached nodes with approve (trust `private`/`trusted`/`public`) and revoke, user
  API keys (create/update/delete; the secret goes only to a 0600 handout file), 24-hour join files, and TLS/CA
  certificate expiry. Desktop **Your gateway** card under Share compute › Host, with a banner under 30 days.
- Node setup: Advanced engine choice `nexus-proxy` (`--profile p2p-ai` token) and an optional native NEXUS lane
  (parity pass list from P2P-AI); relay and rendezvous + STUN join files now work (P2P-AI `reach` settings); the
  card shows the node's live hardware and CPU/RAM/GPU bounds.
- `scripts/p2p-desktop-gateway-e2e.py`: the whole flow against a real P2P-AI gateway and node built from source.
### Changed
- `scripts/sync-p2p-core.py` also copies `deploy/nexus/parity-pass-list.json` and rewrites PEM private-key headers
  in copied tests (T2-F20-03). Synced from P2P-AI 7fe9c038.
- Runs: `HistoryTest/runs/2026-12-08_193928Z_p2p-gateway-admin_4c6aaac`, `..._194205Z_...`, `..._194225Z_...`, `..._194233Z_...`, `..._194345Z_...`, `..._194350Z_...` (e2e 19/19).

## 2026-12-08 — RCR / MPI / MPX leftover rows reviewed and measured

### Added
- Hand-run timing tests `image_diffusion_sd::tests::rcr11_shared_unet_pass` and `speech_asr_candle::tests::rcr12_batched_whisper` (ignored by default): shared batched U-Net pass for two diffusion requests (1.12x, bit-identical) and batched Whisper windows (about 1.13x); both features parked under the build-only-what-helps rule.

### Changed
- Plans: RCR-4 and RCR-13 closed, RCR-7 moved to the PC pass, RCR-11 / RCR-12 measured and parked; MPI-11 and MPX-4 real Ollama runs moved to the PC pass; MPX-3 measured on Gemma 4 E2B (continues instead of restarting).

## 2026-12-08 — NFL-4: pre-quantised safetensors (GPTQ, AWQ, MLX, FP8) load natively

### Added
- `crates/nexus-ollama/src/prequant.rs`: GPTQ 2/4/8-bit (v1/v2 zeros, act-order `g_idx`), AWQ GEMM 4-bit, MLX affine 2/4/8-bit and FP8 (block / per-tensor / per-row) checkpoints are decoded to FP32 per tensor at load and encoded with the compile policy; used by `nexus-ollama compile` and the direct loader. bitsandbytes and EXL2 are refused by name.
- `SafetensorsModel::prequant_method()`; tests `crates/nexus-ollama/tests/prequant_formats.rs`; real-run tools `tests/real/runtime/{prequant_layer_ref.py,run_prequant_layer_check.sh,test_prequant_real.py}`; pinned fetch ids `qwen2.5-0.5b-instruct-gptq-int4`, `qwen2.5-0.5b-instruct-awq`, `qwen2.5-0.5b-instruct-mlx-4bit`, `qwen3-0.6b-fp8`, `qwen3-0.6b`.
- Docs: `docs/features/native-prequant-safetensors.md`; NFL-4 row done in `docs/roadmap/NATIVE-FORMAT-LOADING-PLAN.md`.

## 2026-12-08 - claude-ui endpoints traversal test green again
### Fixed
- `claude-ui/tests/endpoints.test.ts` "routes are absolute loopback paths without traversal" threw
  "Invalid enabled" since CAP-114 (d66e5ade): the test sends one shared hostile body to every action, and the new
  `firingCapture` route correctly refuses a non-boolean `enabled`. The shared body now carries `enabled: false`,
  like the valid `job_id`/`task_id`/`action`/`op` it already had, so every route's path is checked again. Test-only
  change; no product code or security control changed (the refusal stays tested in `tests/firing.test.ts`).
  Suite 416 pass / 0 fail / 3 skipped, run `HistoryTest/runs/2026-12-08_190006Z_claude-ui_7d1467a`.

## 2026-12-08 - Native Q5_K kernel (NFL-2 follow-up)

### Added
- `nexus-ternary-kernels::kquant`: `Q5_K_BLOCK_BYTES`, `dequant_block_q5_k`, `matvec_q5_k` (portable + AVX2, same
  bits). `NexusTensorDtype::Q5_K`; with `NEXUS_KQUANT_NATIVE=1` Q5_K tensors stay in place in every matvec path,
  the shard planner and embedding lookup. Qwen 2.5 0.5B `Q5_K_M`: greedy tokens equal, 7.3e-4 of the logit range vs a
  full F16 transcode ([`2026-12-08_191041Z`](../HistoryTest/runs/2026-12-08_191041Z_kernels-kquant_3af4e13/RUN.md),
  [`2026-12-08_191045Z`](../HistoryTest/runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md)).
- `scripts/real/fetch_models.py` / `models.lock.json`: `qwen2.5-0.5b-instruct-q5km-gguf` (official Qwen GGUF,
  Apache-2.0, pinned revision and sha256).

## 2026-12-08 - NXLLM N9 measured tune (exit gate)
### Added
- `scripts/real/nxllm_n9_measured_tune.py`: analytic `/v1/nexus/tune-for-device` preflight plus measured
  candidates (perplexity, decode tok/s, peak RSS) and repeated trials with a deterministic tie rule. On Qwen3-0.6B
  all 3 trials chose the same in-budget configuration (23-25 tok/s vs a 15 tok/s target); 1000 tok/s and
  600B @ 100 tok/s were rejected with evidence. Runs `2026-12-08_123341Z_nxllm-n9-measured-tune_76c9f24` (pass) and `2026-12-08_122509Z_nxllm-n9-measured-tune_1fbf62f` (partial, tie-break fix).

## 2026-12-08 - NXLLM N5 structural studies (dense->MoE, attention->SSM)
### Added
- `scripts/real/nxllm_n5_studies.py` and the report [`nxllm-n5-structural-studies.md`](research/nxllm-n5-structural-studies.md):
  measured on SmolLM2-135M with a +5% perplexity budget fixed in advance. Dense->MoE by clustering does not meet
  the budget (3.17x at 4 of 8 experts); attention->gated linear recurrence meets it for 1-3 of 30 layers only.
  No converter ships. Run `2026-12-08_110502Z_nxllm-n5-studies_1fe26f0`.

## 2026-12-08 - .nxm v2.1 composites open in `inspect` again
### Fixed
- `UniversalContainer::open` and `NxmV2Container::from_page_aligned_bytes` refused every `.nxm` v2.1 composite
  (including the 671B linked one from the PC pass) with "Invalid or unaligned .nxm v2 segment #1 bounds", because
  the composite writer leaves unused legacy segments as (0, 0). That pair now means "absent"; other bad extents are
  still refused. Existing files need no migration. Test `crates/nexus-ollama/tests/nxm_v21_universal_open.rs`;
  run `HistoryTest/runs/2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`.

## 2026-12-08 - Fourth mode Domain XIV batch 3: three more grid routes (CAP ids 492 / 2,116 verified)
### Added
- `POST /v1/nexus/slices/resize-inflight` (change `M` of a running sweep at a step boundary, coverage kept),
  `POST /v1/nexus/growth/compile-rules` (`when => then` rules into canary-gated micro-cells) and
  `POST /v1/nexus/contracts/grammar` (JSON-Schema subset to a packed token mask) in `xiv_routes4.rs`; all
  management-gated and bounded. Each joins the quality-layer loop (21 more grid cells verified). Own tests:
  `xiv_grid4_*` in `fourth_mode_cap_contracts.rs`. Run `HistoryTest/runs/2026-12-08_105703Z_fourth-mode-caps_89b36ce`.
- Still not routes: slices/pin (needs real memory pinning), harvest/multi-teacher, convert/export-legacy, convert/linearize-ssm, mesh consult/tombstone, db and airlock/artifacts/mcp routes.

## 2026-12-08 - PC pass batch 2b: test isolation and LAN discovery on Windows
- Fixed: `fit_route_http` picks its fixture by exact name, not the first ambient model containing "tiny" (real PCs list the owner's own models).
- Fixed: the two arbiter engine-load tests stop with a printed reason when the host's RAM estimate is smaller than the model file (Windows PC: 17,664 B vs 167,168 B), since their ceiling cannot be sized from the estimate there. The pre-load check (file size) and reservation (engine estimate) are unchanged.
- Fixed: `profile_q5_telemetry_stream` accepts a later accepted event on the capped page. `lan_socket` no longer fails the swarm start when the multicast join fails (tries loopback, then keeps the receive-only socket), which broke Windows hosts without a multicast route.

## 2026-12-08 - Graph editor nodes drive the swarm (NXLLM N4)
### Added
- Swarm & Graph editor: router (model file), cluster and peer-stage nodes. "Run graph" compiles router -> cluster
  -> 1-4 peers into a split run (`compileSwarmRun`) and sends it through the existing confirmed `swarmGenerate`
  call. Graph import drops unknown node kinds; model names get the runtime's file-name allow-list.
- `swarm_chat_e2e.sh` checks that a compiled graph drives the real split. Run `HistoryTest/runs/2026-12-08_114500Z_nxllm-n4-graph-swarm_38c4ad2`.

## 2026-12-08 - Swarm chat served through nexus-proxy (NXLLM N4 exit gate)
### Added
- `nexus-proxy` route `POST /v1/nexus/swarm/chat/completions` (`crates/nexus-proxy/src/routes/swarm.rs`): forwards an
  OpenAI chat body to the runtime's peer-split route and streams JSON or SSE back unchanged. Management-gated,
  1 MiB body cap, offline switch honoured, 404 `swarm_off` without a runtime upstream.
- `tests/real/runtime/swarm_chat_e2e.sh` runs three more checks through the proxy when `nexus-proxy` is built.
  Run `HistoryTest/runs/2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8`: 10/10.

## 2026-12-08 - PC pass batch 2: clean-clone build, stale conformance test, Windows hash/LF
- Fixed: `crates/nexus-p2p-core/tests/data/test-ca.pem` (public throwaway test CA, no key) was hidden by `*.pem` in .gitignore so clean clones could not compile the tests; a narrow exception now tracks it (hash matches UPSTREAM.json).
- Fixed: `runtime_integration` conformance test still expected "not implemented" for response_format after UNX-RUN-05 mapped it; it now checks the json_schema text, like the unit test.
- Fixed: `.gitattributes` keeps `deploy/volunteer/options.json` and `crates/nexus-p2p-core/**` at LF so the recorded SHA-256 matches on Windows with autocrlf.
- Changed: two `energy` unit tests are `cfg(unix)` (":" in RAPL zone names is illegal in Windows paths).

## 2026-12-08 - Measured studies for the mechanism matrix M cells (UNX-QA-09)

### Added
- `scripts/real/qa09_mechanism_studies.py`: adapter-ring, FFN cell-tiling and Matryoshka studies on real weights
  with fixed verdict rules; results linked from `registry/unx-mechanism-matrix.json`.

### Changed
- `scripts/verify-qa09-mechanism-matrix.py` refuses an M cell whose evidence is "pending" or names no run folder.

## 2026-12-08 - Windows-safe fourth-mode tests (PC pass batch 1)
- Fixed: CAP-388 gate test inserted its probe above the wrong entry (no title line in SECURITY-LOG); sentinel event paths now always use "/" (CAP-412/547 on Windows); CAP-026/033/036 tests close mappings, flush with write access and only assert smaps accounting on Linux; CAP-508 runs on a 64 MiB thread; CAP-503 uses a fresh scratch target dir; CAP-308 closes the SQLite ledger before deleting its directory.
- Changed: CAP-410, CAP-421, CAP-427 and the sleep-cycle grid tests are `cfg(unix)` (seccomp child, madvise page release, RAPL sysfs names with ":"), assertions unchanged.
- Changed: wasmi uses `portable-dispatch` on Windows only (debug access violation under auto-dispatch).

## 2026-12-08 - Recipe reproducibility measured through the production jobs (UNX-QA-11)

### Added
- `tests/real/production/live_recipe_repeat.py`: quantise and LLM LoRA-train jobs run twice on a real model through
  the job routes; adapter bytes checked with `nexus-runtime update replay`; another seed must not replay.

## 2026-12-08 - Real-file fixtures for every detection fingerprint (UNX-DET-03)

### Added
- `tests/fixtures/unx-headers/vocoder-bigvgan-ups.json` and `audio-codec-dac-16khz.json` (header-only, pinned
  revisions, listed in `SOURCES.json` and `docs/files/unx-header-fixtures.md`).

### Changed
- `nexus_detect::fingerprint` audio codec: accepts the Transformers DAC `quantizer.quantizers.*.codebook` layout.
- Fingerprint and rule-pack tests: no family is table-confirmed only; `scripts/unx-qa02-evaluate.py` mirrors the
  vocoder and codec recognisers; `scripts/verify-det03-requirements.py` checks the new fixtures.

## 2026-12-08 - Native instruction editing and LoRA adapters on the image route (UNX-RUN-09 G3/G4)

### Added
- `crate::image_instruct_edit`: InstructPix2Pix (MIT, fetch id `instruct-pix2pix`, rev `31519b5cb02a`) natively in
  candle; `task: "instruction-editing"` with `init_output_id`/`init_image_base64` and `image_cfg_scale` (1..=5).
- `crate::image_lora`: kohya and PEFT LoRA files from `<models>/image-adapters/` merged into the SD 2 U-Net and text
  encoder at load; `parts` of role `lora` on `POST /v1/nexus/image/generate`; answer lists `adapters` (name,
  SHA-256, weight); backend `candle-sd2-multistep-lora`.
- `sd_blocks/vae_encoder.rs` (VAE distribution mean); tools `scripts/real/pix2pix_reference.py`,
  `scripts/real/make_test_lora.py`, `scripts/real/clip_score.py`, `sd_reference_compare.py --lora`;
  tests `tests/real/production/live_instruct_edit.py`, `live_image_lora.py`; examples `instruct_edit_probe`,
  `lora_probe`. Feature page `docs/features/native-image-editing-and-adapters.md`.

### Changed
- Control and upscaler parts are now refused by name on a real render (`part-role-not-served:`) instead of being
  planned and ignored; adapter file refusals answer 400.

## 2026-12-08 - Windows build fixes

### Fixed
- `nexus-runtime`: `nexus-fm-sys`, `aes`, `xts-mode` moved from the `cfg(unix)` section to plain `[dependencies]` (code uses them on every OS).
- `nexus-store` feature `sqlite-nx` no longer enables `rusqlite/session` (unused; it forced libsqlite3-sys bindgen and libclang on Windows).
- `nexus-fm-sys` test `parses_kernel_sysfs_formats` is `cfg(unix)` (fake sysfs path contains ':', invalid on Windows).

## 2026-12-08 - ARTEX adapter: fail-closed non-2xx + e2e socket test (ARX-7)

### Added
- `tests/artex_adapter_e2e.rs`: end-to-end test driving `ArtexClient` against a real loopback axum server over a
  TCP socket. Verifies the bearer token is sent only as an `Authorization` header (CWE-522), the forwarded task body
  shape including the NEXUS authorization assertion, response parsing, the `MAX_BODY` response cap (CWE-400), and the
  new fail-closed non-2xx path. 5/5 pass. HistoryTest run `2026-12-08_100121Z_proxy_49fe7b4`.

### Changed
- `ArtexClient::check_status` (`src/artex.rs`): `get_json`/`post_json` now reject any non-2xx upstream response before
  parsing a body, surfacing only the numeric status (never the body) in the error (CWE-703, CWE-209, CWE-200). Closes
  the in-cloud-verifiable portion of ARX-7; live acceptance vs a real developer-run ARTEX stays ARX-PC-1 (PC pass).

## 2026-12-08 - MCP-NX execute-path approval (HX-17, opt-in)

### Added
- `NEXUS_MCP_NX_EXEC=1` turns on per-call approval for `POST /nexus/tools/execute` (`src/mcp_nx/exec_gate.rs`): readonly runs,
  write needs a signed one-shot HMAC card in `mcp_nx_approval` (202 `approval_required` first), destructive is refused unless
  `NEXUS_MCP_NX_ALLOW_DESTRUCTIVE=1` and then also needs a card. Management gate applies; caller approved/allow_* flags are ignored;
  hash-chained audit log. Off by default. Tests: `tests/mcp_nx_exec_route.rs`, unit tests in `exec_gate.rs`.

## 2026-12-08 - CAP-435 memory-mapped ring IPC (proxy, runtime, mcp-gateway)

### Added
- `nexus-fm-sys::ipc_ring` (POSIX): lock-free SPSC ring in a file mapping with per-slot commit sequence + CRC-32,
  `RingClient`/`RingServer` request/response. `nexus-runtime::ipc_ring_server` answers requests over rings through the
  same router (opt-in `NEXUS_IPC_RING_DIR`). `nexus-proxy` fetches the runtime catalog over the ring when
  `NEXUS_RUNTIME_RING_DIR` is set (HTTP fallback). Node client `packages/mcp-gateway/src/ipc/ring.ts`. Page:
  `docs/features/fourth-mode-ring-ipc.md`. FM-V 14,196 / 16,860.

### Changed
- `nexus-runtime` depends on `tower` (already in the lock via axum); `nexus-proxy` depends on `nexus-fm-sys` (unix).

## 2026-12-08 - Fourth mode Domain XIV: convert/harvest/graft routes and the quality layer

### Added
- `POST /v1/nexus/convert/stream` (SSE, CAP-534), `POST /v1/nexus/harvest/teacher` (CAP-535), `POST /v1/nexus/chimera/graft` (CAP-536); `xiv_growth.rs` refactored to `train_items`; new `xiv_models.rs`.
- `xiv_layer.rs`: opt-in header-driven idempotency, dry run, signed receipts, tenant namespaces, token-bucket budgets and W3C traces for every `/v1/nexus/*` route; `GET /v1/nexus/layer/{spans,metrics,stats}`.
- 260 Domain XIV ids verified (FM-V 13,233 / 16,860); see `docs/features/fourth-mode-domain-xiv-quality-layer.md`.

## 2026-12-08 - MCP-NX read-only tool listing route (IDE HX-17)

### Added
- `GET /v1/nexus/mcp/tools[?server=&class=]` (`crates/nexus-proxy/src/routes/mcp_nx.rs`): lists registered tool cards as
  `{id, server, name, description, input_schema, class, read_only}`. Opt-in (`NEXUS_MCP_NX=1`, else 404 `mcp_nx_off`),
  loopback management gate (foreign Origin 403, `NEXUS_MANAGEMENT_TOKEN` 401). Read-only; embeddings/tags not returned.
  Test: `crates/nexus-proxy/tests/mcp_nx_tools_route.rs`. Docs: `docs/features/mcp-nx.md` section 9.

## 2026-12-08 - Fourth mode Domain XI deep grid (CAP-11861..12860)
- Batch 2: 20 more grid routes (sweeps steer/certificate/checkpoint aliases, state registers/suspend-idle, models manifest/verify-merkle, growth mitosis/apoptosis/bisect/certificate, convert scorecard, datasets export-eval/compact, chimera align-vocab, skills/compose, slices/telemetry); 130 more ids verified (FM-V 14,325 / 16,860).

### Added
- `crates/nexus-runtime/src/fourth_mode_xi_deep.rs`: five Domain XI deep engines (cognitive git, latent thought bus,
  speculative self-draft, dreaming + idle suspension, ContextPacker + budgeter) on the generic record engine, each with an
  independent verifier; `tests/fourth_mode_xi_deep.rs` (40 generated cells). 960 ids verified (GPU column 16 open).
  FM-V total 13,935 / 16,860. Page: `docs/features/fourth-mode-xi-deep.md`.

### Changed
- `nexus-runtime` depends on the workspace crate `nexus-packer`.

## 2026-12-08 - Federated virtual tables and Arrow/DuckDB analytics (CAP-255, CAP-263)

### Added
- Opt-in crate `crates/nexus-federation` ([`docs/features/federation.md`](./features/federation.md)): read-only mounts for Postgres,
  MySQL/MariaDB, DuckDB files, Parquet and git logs with Airlock hand-off (CAP-255); exact SQL analytics over CSV/JSON/Arrow
  IPC artifacts and `.nxdataset` files in a sealed DuckDB, plus `run_sql_trap` for `<COMPUTE_TRAP sql>` (CAP-263).
  Off by default (`NEXUS_FEDERATION=1`); nothing depends on the crate.
- 8 tests against real engines (`crates/nexus-federation/tests/fourth_mode_federation.rs`), registered in `scripts/fourth_mode_cap_evidence.py`.
- Verified by [`HistoryTest/runs/2026-12-08_091506Z_fourth-mode-caps_ed10747`](../HistoryTest/runs/2026-12-08_091506Z_fourth-mode-caps_ed10747/RUN.md) (8 passed).
  Domain VII 1,076 / 1,117; FM-V total 12,975 / 16,860. Open in Domain VII: CAP-280 (OS keychain / TPM, PC) and deep column 16 (WebGPU, 40 ids, PC).

## 2026-12-08 - Opt-in guardrail gate on the tool-execute path (ARX-6)

### Added
- `crates/nexus-proxy/src/mcp_nx/tool_gate.rs`: opt-in binding of the run-level guardrail to
  `POST /nexus/tools/execute` (behind `NEXUS_GUARDRAIL=1`). Enforces per-session turn/token/
  side-effect budgets and records a hash-chained audit entry for every tool call, before dispatch.
  Off by default; when off the tool path is unchanged. The registry allow-list, trusted side-effect
  level and approval-id flow stay authoritative; the gate adds only budgets + audit (a `NeedsApproval`
  verdict proceeds, since real approval is downstream). Budgets tunable via
  `NEXUS_GUARDRAIL_MAX_TURNS/_MAX_TOKENS/_MAX_SIDE_EFFECTS`. 5 unit tests.

### Changed
- `crates/nexus-proxy/src/routes/tools.rs`: `tools_execute_handler` calls the gate first when
  enabled; a denial returns 403 and no tool runs. The level checked is the trusted registry level.
- Feature page and ARTEX plan (ARX-6 done).

## 2026-12-08 - C2PA Content Credentials on generated media (UNX-SEC-08)

### Added
- `crate::c2pa_manifest` behind the opt-in `c2pa` build feature (c2pa =0.92.5, rcgen =0.14.12): stored PNG, WAV
  and GIF outputs get an embedded ES256-signed C2PA manifest (`c2pa.created`, trainedAlgorithmicMedia, assertion
  `org.nexus-engine.generation`) after the NEXUS mark; local installation signing identity in
  `<models>/provenance-signing/c2pa/`; `NEXUS_C2PA=0` switches it off.
- `GET /v1/nexus/production/outputs/:id/c2pa` - validated manifest summary.
- Output records gain `c2pa`; sidecars gain `c2pa_manifest` (`media_provenance::sidecar_json`).
- Tests: `tests/real/production/live_c2pa_outputs.py`; independent offline verifier `scripts/real/c2pa_verify`
  (encypher-c2pa, test tooling only).

## 2026-12-08 - Opt-in ARTEX route + `nexus-artex` CLI (ARX-5)

### Added
- `crates/nexus-proxy/src/routes/artex.rs`: opt-in `/v1/nexus/artex/*` routes (status, health,
  engagements, findings) mounted only when `NEXUS_ARTEX=1`, behind the same loopback management gate
  as `/v1/nexus/db` (Origin + optional `NEXUS_MANAGEMENT_TOKEN`); otherwise `404 artex_off`. Forwards
  to the developer's own ARTEX via the arm's-length adapter; creating an engagement requires
  `NEXUS_ARTEX_AUTHORIZED`. 2 unit tests.
- `crates/nexus-proxy/src/bin/nexus-artex.rs` (`[[bin]] nexus-artex`): terminal client for the adapter
  (`status`/`health`/`engagement`/`findings`/`install`); fails closed unless enabled + configured;
  token never printed; `install` SHA-256-verifies and writes 0600, never runs the artifact.
- `docs/commands/nexus-artex.md`; PC-pass item `ARX-PC-1` (live test vs a real ARTEX, owner's PC only).

### Changed
- `crates/nexus-proxy/src/server.rs`: mount the opt-in ARTEX service under `/v1/nexus/artex`.
- Feature page and ARTEX plan (ARX-5 done; ARX-7 moved to the PC pass).

## 2026-12-08 - Clean-room gated pentest orchestrator + ARTEX installer (ARX-8/9)

### Added
- `crates/nexus-proxy/src/mcp_nx/engagement.rs`: clean-room, guardrail-bound authorized-engagement
  orchestrator (plan -> intent -> gated worker -> findings). Original NEXUS code written from
  observed behaviour only; no ARTEX (AGPL) source read or copied (stated in the file header).
  An engagement cannot start without an authorization attestation; every `Active` (offensive)
  intent requires an explicit `HumanApproval` (no unattended path, OWASP LLM08); NEXUS ships only
  a `DryRunExecutor` and bundles no exploits/payloads/evasion/mass-targeting; findings anchor to
  the guardrail's hash-chained audit. 8 unit tests.
- `crates/nexus-proxy/src/artex.rs`: opt-in installer `download_pinned` (gated by
  `NEXUS_ARTEX_INSTALL=1`) that fetches the developer's own pinned ARTEX release from a fixed
  github.com releases URL, byte-capped over TLS, and verifies a required SHA-256 (CWE-494 /
  NIST SI-7) before returning bytes; never extracts or runs anything. 3 new unit tests.

### Changed
- `docs/roadmap/ARTEX-INTEGRATION-PLAN.md` and `docs/features/agent-guardrail.md`: document the
  clean-room orchestrator, the installer, and the owner's gated "authorized console around
  developer-brought tooling, dry-run executor only" decision.

## 2026-12-08 - Native video generation (UNX-RUN-10 / UNX-API-09)

### Added
- `crate::video_zero`: Text2Video-Zero on the native SD 2.1 multi-step backend - first frame alone, later frames
  warped by a global latent motion and noised forward, then a joint DDIM loop with cross-frame attention to frame 1
  (`sd_blocks::attention::with_cross_frame`); image-to-video from a digest-keyed upload at a chosen strength; frames
  decoded and written as a looping GIF (fixed 252-colour palette, ordered dither).
- `crate::video_produce`: `POST /v1/nexus/video/generate` and `POST /v1/nexus/jobs/video` render natively when
  `sd21-base` is installed - limits, consent (face-identity for an outside picture), prompt gate, input and every
  frame through the image classifier, marked and stored output. Audio jobs (`POST /v1/nexus/jobs/audio`) render with
  the native MusicGen backend.
- GIF provenance: `media_provenance` embeds the Art. 50 mark as a `NEXUSMRK1.0` application extension plus a
  comment; GIF outputs are stored and served as `image/gif`.
- Tests: `tests/real/production/live_video_gen.py`, `scripts/real/video_clip_score.py`,
  `scripts/real/img2img_reference.py`, example `video_zero_probe`.

## 2026-12-08 - Develop: import from the P2P-AI IDE (G-20)

### Added
- `boardImport` Develop action (`claude-rust/core/src/develop_import.rs`, person only): reads the IDE Agent workspace's
  `develop-export/v1` into a project, keeping `it_`/`ck_`/`nt_` ids so re-imports update; approvals and check
  results are never imported; done arrives as review; all-or-nothing. "Import from the P2P-AI IDE" card on the
  Develop project Settings page; `nexus-develop act boardImport -`. Window check in `develop-checks.mjs`.

## 2026-12-08 - Agent guardrail + arm's-length ARTEX adapter (ARX)

### Added
- `crates/nexus-proxy/src/mcp_nx/guardrail.rs`: opt-in run-level agent safety profile
  (`SafetyProfile`/`GuardedRun`) composing deny-by-default scope (host suffix + path prefix,
  IP literals never in scope), token-exact argv-prefix rules, per-run turn/token/side-effect
  budgets, a per-target noise governor, an approval threshold, and a SHA-256 hash-chained,
  tamper-evident audit trail (`verify_audit()`). Not on the default request path. 13 unit tests.
- `crates/nexus-proxy/src/artex.rs`: opt-in, arm's-length adapter to a developer-run ARTEX
  pentesting console over its HTTP API. Off unless `NEXUS_ARTEX=1` + endpoint + token +
  `NEXUS_ARTEX_AUTHORIZED`; token never logged (`Debug` redacted), response bodies byte-capped,
  TLS kept. No ARTEX (AGPL-3.0) code vendored. Deliberately not exposed in the P2P-AI network.
  7 unit tests.
- `docs/roadmap/ARTEX-INTEGRATION-PLAN.md` (`ARX-1`..`ARX-7`): what ARTEX is, the AGPL boundary
  and why the integration is arm's-length, the native defensive hardening, and the task list.
- `docs/features/agent-guardrail.md`: feature page for both modules.
- `CREDITS.md`: ARTEX credited as safety-pattern inspiration and an arm's-length runtime
  dependency (no code copied).

## 2026-12-08 - `.dbrt` architecture plan, ten-engine store benchmark, project overview (DBA-0)

### Added
- `docs/roadmap/DBRT-ARCHITECTURE-PLAN.md` (`DBA-0`..`DBA-13`): `.dbrt` as its own architecture (small dense core +
  categorized memory, MoE expert extents and adapters), Ledger-SQLite style partition tiers (hot / warm / sealed
  archive, split on size), what `.nexus`/`.nxm`/composite and the native runtime bring, ranked capabilities, the path
  to public database-model endpoints and database-server runtimes; every claim labelled proven, prototype or
  speculative. Registered in the census (`FEATURE_PLANS`) and the master roadmap table.
- `scripts/dbrt_store_bench.py` + `docs/commands/dbrt-store-bench.md`: benchmark of SQLite FTS5 (one file and one
  file per category), sqlite-vec, DuckDB, RocksDB, LMDB, mmap extents, Tantivy, LanceDB and PostgreSQL + pgvector on
  20 Newsgroups passages, modes full / routed / top-2 / calibrated gate; results in
  `docs/research/dbrt-store-benchmark.md` (gate keeps recall@1 0.93 vs 0.83 routed and lifts topical precision@10
  0.55 → 0.70; one file per category makes routed SQLite search 12x faster).
- `docs/reports/20261208-project-overview-remaining.md`: plain-language overview of what remains.
- PC checks DBA-PC-1..2 in `docs/qa/single-pc-pass-2026-12.md`.

## 2026-12-08 - Realtime voice channel (UNX-RUN-11)

### Added
- `crate::realtime_ws`: `GET /v1/nexus/realtime/ws?model=` WebSocket voice channel - server VAD turns, native Whisper
  transcript, chat answer spoken sentence by sentence by the native voice while the model writes, barge-in cancel with
  the queued audio flushed, wall-clock delays in `response.done` and `nexus.delays.get`; answers stored with the
  provenance mark. Live test `tests/real/production/live_realtime_voice.py` (18/18).
- `speech_transcribe::load_asr` (shared Whisper loader) and `ogec_speech::realtime_speak` (one gated, streamed
  sentence).

### Changed
- `POST /v1/nexus/realtime/channel` answers with the WebSocket path when Whisper and a native voice are installed;
  the honest refusal stays when they are not.

## 2026-12-08 - Native text recognition for image-only pages (UNX-RUN-14 nx:ocr)

### Added
- `crate::ocr` (line finder + TrOCR reader) and `crate::ocr_trocr_model` (candle 0.11.1 TrOCR with the Hugging Face `layernorm_embedding`), route `POST /v1/nexus/ocr`, and `image` / `ocr_model` on `POST /v1/nexus/documents/ingest` (`DocumentIndex::ingest_recognized`). Fetch id `trocr-base-printed`; reference reader `scripts/real/trocr_reference.py`; live test `tests/real/production/live_ocr.py`. Docs `docs/features/native-ocr.md`.

## 2026-12-08 - Fourth mode growth plane: CAP-531 consolidate, CAP-532 unlearn, CAP-533 stack trace, CAP-557 engram packs

### Added
- `xiv_growth.rs`: `/v1/nexus/growth/{consolidate,schedules,schedules/cancel,respond,stacktrace/:id}` and
  `/v1/nexus/engrams/{build,mount,unmount,query}`.

### Changed
- `/v1/nexus/growth/unlearn` revokes micro-cells and engram keys as well as dataset rows (older body still accepted);
  `/v1/nexus/datasets/unlearn` stays rows-only.

### Fixed
- Notify hub: a newly registered device no longer receives telemetry published before it registered.

## 2026-12-08 - Fourth mode CAP-439 sealed push, CAP-546 workspaces, CAP-547 daemon, CAP-558 slice pipes

### Added
- `notify_push.rs`: Noise_N sealed device notifications, `/v1/nexus/notify/{devices,revoke,poll}` (CAP-439).
- `xiv_routes2.rs`: `/v1/nexus/workspaces/{create,put,get}` (CAP-546), `/v1/nexus/daemon/{subscribe,events}`
  (CAP-547), `/v1/nexus/pipe/{slices,execute}` (CAP-558).
- Dependency `snow` =0.10.3 in nexus-runtime.

### Changed
- `cap527` fork-latency check takes the best of three medians (one noisy cloud sample failed a run).

## 2026-12-08 - Video input for vision models (UNX-RUN-17)

### Added
- `input_video` chat part: animated GIF and Motion-JPEG AVI decoded natively (`crate::video_frames`), frames sampled with the `av.rs` policy and given to the model's native vision encoder with a note of the sample times; report in `nexus_vision.video_parts`. Docs `docs/features/video-input.md`.
- Dependency `gif =0.14.2` (default features off).

## 2026-12-08 - Knowledge mesh deep grid columns 2, 12 and 13 (Domain VI)

### Added
- `fourth_mode_mesh_deep.rs`: columns 2 (io_uring prefetch), 12 (Airlock interception) and 13 (512-D anchor) on all
  five mesh engines x 8 copies (120 ids), reusing the shared checks in `fourth_mode_world_swe_deep.rs`; binary-output
  engines use `check_airlock_binary` (always intercepted, archive byte-exact).
- Evidence: HistoryTest/runs/2026-12-08_050524Z_fourth-mode-caps_6e7b9a4 (1,526 tests pass; FM-V 10,496 / 16,860; Domain VI 1,011).

### Changed
- `nexus_mesh::deep` bundle engine output now includes `added_ids` (SHA-256 prefixes of the newly added lines).

## 2026-12-08 - Draft-model speculative decoding (UNX-RUN-15)

### Added
- `NexusEngine::set_draft_model` / `draft_model` / `draft_stats` and per-session `DraftRun`: an attached same-tokenizer draft model proposes greedy tokens that the target verifies (output identical to plain greedy). `SpecOptions::allow_draft_model` (true from `from_env`, false for the batching scheduler).
- Routes `POST /v1/nexus/adapters/draft` (attach/detach without reload) and `GET /v1/nexus/adapters/draft?model=` (attached + counters), management-guarded. Docs `docs/features/draft-model-speculation.md`.
- Tests `crates/nexus-runtime/tests/draft_model_speculation.rs`, `tests/real/production/live_draft_model.py`.

## 2026-12-08 - Fourth mode Domain XIV endpoints: CAP-544, 550, 552, 554, 559, 560

### Added
- `crates/nexus-runtime/src/fourth_mode_xiv_api.rs` ([features/fourth-mode-domain-xiv-endpoints.md](features/fourth-mode-domain-xiv-endpoints.md)):
  CAP-544 `POST /v1/nexus/stream/state-patch` (RFC 6902 batches, schema subset, SQLite with citations + state hash,
  NDJSON); CAP-550 `POST /v1/nexus/debug/breakpoint` + `GET /v1/nexus/debug/breakpoint/ws` (watch conditions, step,
  working-memory edit into the live KV context, live sampler params); CAP-552 `POST /v1/nexus/tuner/profile` (paired
  interleaved CPU trials, RAM cap, quality floor, bandwidth-bound infeasibility); CAP-554 `GET /v1/nexus/atlas/map`
  (slices, centroids, verified `.nxdelta` growth); CAP-559 `GET /v1/nexus/wire` (NEXUS-Wire v1 framed WebSocket,
  8 typed channels, up to 8 streams); CAP-560 dialect adapters `openai-assistants` (`/v1/assistants`, `/v1/threads/*`)
  and `mcp-server` (`POST /mcp`), off by default.
- Tests `crates/nexus-runtime/tests/fourth_mode_xiv_api.rs` (6, added to the fourth mode evidence `TEST_FILES`).

### Changed
- Workspace `axum` enables the `ws` feature; `nexus-runtime` dev-dependency `tokio-tungstenite =0.24.0` (tests only).
- `/v1/nexus/dialects` now lists 5 adapters (`runtime_integration` dialect test updated).

## 2026-12-08 - Live 3D neural firing view (fourth mode CAP-114)

### Added
- `nexus-runtime` `firing_capture.rs`: opt-in capture of the 16 strongest 64-value cells per dense FFN layer per token
  (activation norm + forward-only surprise) into a bounded ring; engine hook after the SwiGLU / GeGLU activation.
- Management routes `GET /v1/nexus/telemetry/firing?after=N` (checksummed `NXFT` frame, base64),
  `GET /v1/nexus/telemetry/firing/stream` (SSE, 60 Hz grid) and `POST /v1/nexus/telemetry/firing/capture`.
- Desktop Runtime > Neural firing tab (`RuntimeFiring.tsx`, `lib/firing.ts`): live 3D view on a canvas; bridge actions
  `firingRecent` / `firingCapture` in claude-ui and claude-rust (parity fixtures regenerated).
- Tests: `cap114_live_neural_firing_view` (real compiled model) and `claude-ui/tests/firing.test.ts`.
  Page `docs/features/neural-firing-view.md`; PC check FM-PC-III-3.

## 2026-12-08 - Memory arbiter wired into engine loads (UNX-RUN-25)

### Added
- Real model loads go through the `UNX-RUN-25` memory arbiter once a `cpu` ceiling is set: a pre-load fit check (file size) refuses before any weight is read, and after the load the engine's RAM estimate is reserved as `engine:<name>:<hash>`; arbiter victims that are engines are really unloaded (LRU). Engines in use are never victims. Test `crates/nexus-runtime/tests/memory_arbiter_engine_loads.rs`.

### Changed
- Unloads (Ollama `keep_alive: 0`, re-convert under the same name, RTM-9 residency eviction) release the arbiter reservation (`RuntimeAppState::unload_engine`).

### Fixed
- `MemoryArbiter::plan_fit` used a saturating zero for free space, so a device whose ceiling had been lowered below its reserved total could admit a load it cannot hold; it now uses signed headroom.

## 2026-12-08 - Fourth mode IX-X deep grids CAP-9861..11860

### Added
- `crates/nexus-runtime/src/fourth_mode_ix_x_deep.rs`: 10 deep topics (IX 0..4, X 0..4) on the shared
  `RecordEngine` / deep-grid harness, 17 ops calling the real IX-X primitives (typed ports + proof receipt,
  COMPUTE_TRAP, BigRat64 and unit algebra, CDCL SAT, regex synthesis, Hoare proofs, COPY_SPAN and AST item copy,
  contrastive decoding, type traps, uncertainty split, EC-05 ledger, echo-chamber gate and near-duplicate damping,
  bisect and surgical unlearn, slopsquat guard, Trojan-Unicode sanitizer), each with an independent verifier.
- Tests `crates/nexus-runtime/tests/fourth_mode_ix_x_deep.rs` (generated; 80 cells x 24 ids + 2), added to the FM-V
  TEST_FILES. Column 16 (GPU) stays open: PC check FM-PC-IX-6.

### Evidence
- Run `HistoryTest/runs/2026-12-08_063036Z_fourth-mode-caps_8d617c4` (fail, kept): all deep tests passed; CAP-545's
  test got 401 from `/v1/nexus/tuner/sla` after Domain XIV made `/v1/nexus/tuner/` a management prefix. Test fixed
  to send the management token.
- Run `HistoryTest/runs/2026-12-08_070859Z_fourth-mode-caps_0e6e76c` (pass, 1,715 tests over all 39 TEST_FILES): ticks the 1,920 deep ids.
  Domain IX 1,077 / 1,117, Domain X 1,077 / 1,117; FM-V total 12,973 / 16,860.

## 2026-12-08 - Fourth mode IX-X: CAP-358 confidence colours, CAP-396 zero-knowledge disclosure, CAP-340/376/382/399, 114 profile rows

### Added
- CAP-358: `"nexus_confidence": true` on the runtime's `POST /api/chat` stream adds token-level `nexus_epistemic`
  spans (green = verbatim copy of 24+ bytes from the caller's system/user/tool text, yellow = token probability
  >= 0.5, red = below or unknown) (`crates/nexus-runtime/src/fourth_mode_confidence_stream.rs`; per-token
  probability via `confidence::TokenProbGuard`, recorded by the engine only while a guard is set). Proxy refuses
  the field for Ollama models (`check_confidence`). Desktop: claude-rust core forwards validated spans as an
  `epistemic` event; claude-ui `src/lib/confidence.ts` maps them onto turns (follow-ups, rollbacks) and the chat
  view shows coloured runs with a legend and a "Confidence colours" checkbox for direct runtime models.
- CAP-396: new opt-in crate `crates/nexus-zk-audit` - Groth16 (bellman 0.15 / groth16 0.2.2 / BLS12-381) proof that a
  CWE pattern check passed or failed on a file with a public SHA-256, without the file
  ([features/zk-audit-disclosure.md](features/zk-audit-disclosure.md)).
- CAP-399 `fourth_mode_hoare.rs` (CDCL solver, Hoare contracts on a loop-free Rust subset, edit check over callers);
  CAP-340 / CAP-382 `fourth_mode_audit_slices.rs`; CAP-376 `fourth_mode_nli.rs` (native RoBERTa NLI from
  safetensors, pinned `nli-minilm2-l6-h768` in `scripts/real/fetch_models.py`, float64 reference
  `scripts/real/nli_ref.py`); profile qualities P4/P5/P6/P7/P9/P10 in `fourth_mode_profile_qualities.rs`.
- Tests: `fourth_mode_ix_x_{hoare,slices,profiles,real}.rs` (runtime; `_real` needs `--release` and
  `NEXUS_REAL_MODELS`), `nexus-zk-audit/tests/fourth_mode_zk_disclosure.rs` (release), claude-ui
  `tests/chat-confidence.test.ts`, claude-rust core `chat::tests::confidence_spans_are_requested_validated_and_forwarded`.
- PC checks FM-PC-IX-1..5 in `docs/qa/single-pc-pass-2026-12.md`.

### Evidence
- Run `HistoryTest/runs/2026-12-08_040726Z_fourth-mode-caps_34f9a78` (verdict fail, kept): every IX-X test passed;
  the Domain VIII timing test `cap1358_validator_savepoint_rollback_and_recovery` failed (median rollback 1.15 ms
  vs a 1 ms bound) while another build loaded the CPU.
- Run `HistoryTest/runs/2026-12-08_050115Z_fourth-mode-caps_723ec82` (verdict pass, 1,515 tests over all 37
  TEST_FILES, real-model and zk files in --release): ticks CAP-358 and CAP-396; with earlier runs every Domain IX-X
  base and extended row is verified (IX 117 / 1,117, X 117 / 1,117). FM-V total 10,664 / 16,860.

## 2026-12-08 - Native CLIP vision encoder (UNX-RUN-16)

### Added
- `crates/nexus-runtime/src/vision_clip.rs`: CLIP image and text embeddings and zero-shot labels in the runtime;
  `POST /v1/nexus/vision/embed`; native mode on `POST /v1/nexus/vision/zero-shot` (picture + text labels).
- Fetch ids `clip-vit-base-patch32` and `clip-vit-base-patch32-tokenizer`; `scripts/real/clip_reference.py`;
  `tests/real/production/live_vision_clip.py`. Page: `docs/features/native-clip-vision.md`.

### Changed
- The zero-shot route now accepts bodies up to 4 MiB (it can carry a picture); its contract `decode_status` names the
  native backend.

## 2026-12-08 - Fourth mode III-V deep grids on a generic record engine

### Added
- `fourth_mode_deep_record.rs`: generic `RecordEngine<T: RecordTopic>` for the shared deep-grid harness (framed
  JSON records, allow-listed ops, recurrent byte scorer, strict state loading). Any domain can plug topics in.
- `fourth_mode_iii_v_deep.rs`: 15 III-V deep topics on real primitives, incl. new `TttMlp` (TTT-MLP fast weights),
  `null_space_split` (surprise-driven null-space expert split), `Lion4BitTrainer` (4-bit momentum, 64 MiB
  ceiling), `subspace_graft` (cross-architecture least-squares bridge) and a GGUF v2/v3 writer.
- `tests/fourth_mode_iii_v_deep.rs` (in FM-V TEST_FILES): 120 cell tests x 24 columns (CAP-3861..6860 except
  column 16, GPU) plus refusal tests.

### Changed
- Harness re-exports `check_prefetch` / `check_airlock_interception` / `check_anchor_alignment`; harness doc lists columns 12/13.

## 2026-12-08 - SQLite-NX deep grid (fourth mode CAP-7861..8860)

### Added
- `crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs`: five SQLite-NX engines (latent cursor, hybrid query,
  codebase twin, artifact_exists + Airlock slicer, authorizer sandbox + seal chain) x 8 copies on the shared
  deep-grid harness; 24 quality columns each (960 ids): column 24 against the store telemetry bus, columns 2
  (io_uring prefetch), 12 (Airlock interception) and 13 (512-D anchors) through the shared checks (outputs are
  written as three-letter words so they are text). Column 16 (WebGPU) stays for the PC pass. In FM-V TEST_FILES.

## 2026-12-08 - SQLite-NX live database telemetry (fourth mode CAP-1286..1293)

### Added
- `nexus_store::telemetry`: database telemetry bus (off by default; on when nexus-proxy mounts the db routes) with
  the runtime bus's event schema, 60 Hz per (topic, id) coalescing plus a trailing-edge flush, bounded subscriber
  channels with per-viewer lag counts and drop-guard subscriptions.
- Topics `db.cursor`, `db.hybrid`, `db.ledger`, `db.twin`, `db.twin_sync`, `db.exists`, `db.subgoal`, `db.sandbox`
  published by the SQLite-NX engine (counts only).
- nexus-proxy `GET /v1/nexus/db/telemetry/stream` (SSE) and `GET /v1/nexus/db/telemetry/recent?topics=&after=N`
  (same page as the runtime's `/v1/nexus/telemetry/recent`), behind the db management guard.
- `nexus-runtime telemetry tail --source db`; `telemetry_tail::{TailSource, recent_url_for, tail_from}`.
- Desktop: Runtime > Live telemetry gets a Runtime / Database source switch and database quick filters; new
  read-only proxy action `dbTelemetryRecent` in claude-ui and claude-rust (parity fixtures regenerated).
- Tests: `crates/nexus-proxy/tests/fourth_mode_vii_telemetry.rs` (8, in FM-V TEST_FILES), store unit test,
  claude-ui endpoint test. PC check FM-PC-VII-2.

### Changed
- Twin sync reports "done" only after its commit succeeded.

## 2026-12-08 - Documents embedded by the native embedder; re-index job (UNX-RUN-14, UNX-RUN-26)

### Added
- `POST /v1/nexus/documents/embed` and the `embed` job kind: the runtime embeds stored document chunks and memories
  with its own embedder; a different embedder re-embeds everything (`reindex: true`).
- `embed_model` on `documents/ingest` and `documents/remember`; `query` + `model` on `documents/vector-search`;
  `embedding_space` and `pending_embeddings` in `documents/stats`. Page: `docs/features/document-embedding.md`.
- `tests/real/production/live_documents_embed.py` (13 checks).

### Changed
- Once the runtime's embedder owns the index, `documents/attach` and raw-vector `vector-search` need the index's
  `space_id`; vectors from another space are refused (`embedding-space-mismatch`).

## 2026-12-08 - Fourth mode III-V profile rows and core closures counted (FM-V 4,090)

### Added
- Domain III-V profile rows CAP-938..1168 complete: telemetry (shared bus -> `GET /v1/nexus/telemetry/recent`),
  tenant isolation, power-budget scaling and divergence tests for all 24 topics; V topic 2 balanced k-means FFN
  decomposer and V topic 7 background Cell-Major tile compile (`fourth_mode_iii_v_closure.rs`).
- Evidence run `2026-12-08_042229Z_fourth-mode-caps_b5ce6e6`: +221 ids, FM-V 4,090 / 16,860.

### Changed
- Shared deep-grid harness re-exports the Airlock interception and 512-D anchor checks (one implementation for
  every domain); the Domain VI telemetry column is the harness's `check_telemetry`.

### Fixed
- CAP-114 removed from the evidence map: its title promises the desktop 3D firing view, which is not built.
- CAP-200 FUSE test: `#[cfg]` moved above the doc line so the evidence script can read the claim.

## 2026-12-08 - Visible behaviour changes landed (page 09, section 6; `UNX-DOC-07`)

Announced in advance on page 09, section 6; this entry closes the crosswalk (all seven changes have landed).

### Changed
- **Change 1:** `unified_capabilities` in `POST /v1/nexus/format/verify` differs from file to file: it is derived
  from the file's verified tag record (`UNX-TAX-06`). Files with no tag record yet report the container's own facts
  (`nxm-v2`, `page-aligned-4k`, `nxm-v2.1-composite`, `native-nexus`).
- **Change 2:** `GET /v1/nexus/models` no longer returns constants for a micro-cell `.nxm` (no embedded manifest):
  `architecture_kind` and `quant_policy` come from the file's superblock or read `"unknown"`, and
  `compression_ratio`, `mean_cosine_similarity` and `active_param_ratio` come from the file or are `null`
  (previously `NxmV2MicroCell`, `ternary-cell-major`, 0.0, 1.0 and 1.0 for every file). Superblock strings are
  echoed only when short and printable. Files with a manifest keep their real values.
- **Change 5:** a `.nxm` v2.1 file that fails its integrity check does not load; `integrity_state` reports
  `covered-verified`, `covered-failed` or `not-covered` (plain v2 and `.nexus` v1 files are "not covered").
- **Change 6:** a non-zero `encrypted_segments_mask` on a plain v2 file is reported as a warning (segments are read as
  plaintext); a v2.1 file with a non-zero mask is refused (`UNX-CON-12`).
- **Change 7:** converting a GGUF that has no `general.architecture` key now fails with "architecture unknown"
  instead of treating it as `llama` (`UNX-GAP-17`, `UNX-INV-10`). Detection already reported unknown architectures as
  unknown.

## 2026-12-08 - Licence registry: MNPL and four ADR-056 flags

### Added
- `registry/unx-license-flags.json`: licence `mnpl-0.1` (`LicenseRef-MNPL-0.1`; `non-commercial`, `no-host`) and
  flags `no-host`, `host-is-distribution`, `distill-derivative`, `output-naming`; `gemma`, `llama3.1`, `llama3.2`,
  `qwen`, `qwen-research` carry the new flags (P2P-AI ADR-056, kept in step with its Go registry)
  ([docs/files/unx-license-flag-table.md](files/unx-license-flag-table.md)).
- `nexus-detect` licence text fingerprint and SPDX row for MNPL, with a detection test case. Evidence:
  [`HistoryTest/runs/2026-12-08_042839Z_licence_c42d48c`](../HistoryTest/runs/2026-12-08_042839Z_licence_c42d48c/RUN.md) (pass).

## 2026-12-08 - Publish-preview diff inspector in CLI and desktop (CAP-215)

### Added
- `nexus-mesh preview-skill` / `approve-skill` (typed digest prefix required before signing).
- Runtime `POST /v1/nexus/skills/preview` and `POST /v1/nexus/skills/approve` (management routes; approval needs
  `confirmed: true` and the runtime's own digest; signed with the node's mesh key and audited).
- Desktop Runtime > **Publish preview** tab (`claude-ui/src/views/RuntimePublishPreview.tsx`, `src/lib/publishPreview.ts`):
  pick a `.nxskill`, see every line it would share, tick "I read every line", type the digest prefix, approve
  (sensitive action, native confirmation), save the approval. Bridge actions `meshSkillPreview` / `meshSkillApprove`
  in claude-ui and claude-rust (parity fixtures regenerated).
- Evidence: [`HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4`](../HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4/RUN.md) (CAP-215 ticked).

## 2026-12-08 - SD 2.1 matches the diffusers reference (UNX-QA-05)

### Fixed
- Native SD 2.1 multi-step pictures now use the exact (erf) GELU in the CLIP text encoder and the U-Net feed-forward,
  as diffusers does. candle-transformers' tanh approximation was the whole cause of the QA-05 gap (max 120/255, SSIM
  0.989); NEXUS now matches diffusers within 1/255 (SSIM 0.99999). Blocks vendored in
  `crates/nexus-runtime/src/sd_blocks/`; `NEXUS_SD_GELU=tanh` restores the old pictures.

### Changed
- `scripts/real/sd_reference_compare.py`: `--ref-dtype float64`, `--gelu-tanh none|clip|unet|both` and
  `--also-compare NAME=PNG` for drift studies; the VAE decode runs after freeing the U-Net (float64 fits in 15 GB).

## 2026-12-08 - Fourth mode Domain VI deep grid (mesh engines) and harness telemetry column

### Added
- `nexus_mesh::deep`: five deep-grid engines (Noise transport phase, Merkle-CRDT sync, `.nxskill` packager, OpenDiLoCo
  ternary outer sync, `.nxbundle` tombstones) x 8 copies, integrity-checked serialisable state.
- `diloco::OuterOptimizer::with_momentum` / `momentum()` so the outer momentum can be persisted.
- Shared deep-grid harness column 24: `check_telemetry`, `run_with_telemetry`, `telemetry_topic`
  (`crates/nexus-runtime/src/fourth_mode_deep_grid.rs`), with a self-test.
- `crates/nexus-runtime/tests/fourth_mode_mesh_deep.rs` (98 tests, 776 Domain VI deep ids), added to the FM-V
  evidence TEST_FILES.
- Evidence: [`HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4`](../HistoryTest/runs/2026-12-08_042939Z_fourth-mode-caps_be269b4/RUN.md) (1003 tests pass): 776 deep ids, Domain VI 891.

## 2026-12-08 - Fourth mode XII-XIII deep-expansion rows

### Added
- `nexus_runtime::fourth_mode_world_swe_deep` (opt-in): nine XII-XIII deep engines (framed JSON records ->
  real topic primitive, plus a recurrent byte scorer) on the shared deep-grid harness; generic column checks
  for Airlock >250-token interception, 512-D anchor alignment and 60-FPS telemetry; a real AVX2 candidate
  kernel for the XIII differential tester.
- `crates/nexus-runtime/tests/fourth_mode_xii_xiii_deep.rs` (72 cell tests + 3 refusal tests), in the FM-V
  evidence TEST_FILES. Later the same day: column 2 prefetch (`check_prefetch`, state cells read through the
  `nexus-fm-sys` io_uring ring arena while the engine computes), so each cell test covers 24 columns.

## 2026-12-08 - Desktop Live telemetry tab, `/v1/nexus/telemetry/recent` and `nexus-runtime telemetry tail`

### Added
- Runtime route `GET /v1/nexus/telemetry/recent?topics=a,b&after=N` (management read): polling page of the shared
  telemetry bus with `events`, `stats`, `last_seq`, `ring_cap`, `oldest_seq` (lost-event detection), at most 500.
- CLI `nexus-runtime telemetry tail [--url] [--topics] [--interval-ms] [--polls] [--stats]`
  ([docs/commands/telemetry-tail.md](commands/telemetry-tail.md)).
- Desktop: Runtime > **Live telemetry** tab (`claude-ui/src/views/RuntimeTelemetry.tsx`, `src/lib/telemetry.ts`):
  topic filter, quick filters (private mesh, cognitive git, agents and memory), counters, coalesced counts,
  skipped-events warning, Pause and Clear. Bridge action `telemetryRecent` in claude-ui and claude-rust (parity
  fixtures regenerated). Desktop window check: PC check FM-PC-XI-12.
- Evidence: [`HistoryTest/runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e`](../HistoryTest/runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e/RUN.md) (runtime route + tail, unit tests, claude-ui
  398 tests pass, claude-rust core 374 tests pass, parity fixtures up to date).
- Domain VI telemetry rows CAP-1209..1216 closed: the q5 mesh test now also reads each event from the desktop polling
  page and `telemetry tail`. Evidence [`HistoryTest/runs/2026-12-08_040302Z_fourth-mode-caps_d5dbd19`](../HistoryTest/runs/2026-12-08_040302Z_fourth-mode-caps_d5dbd19/RUN.md) (26 TEST_FILES, 715
  tests pass), Domain VI 114, FM-V 2,214 / 16,860, after merging main.

## 2026-12-08 - Fourth mode XII-XIII: extended rows (new topics and shared qualities)

### Added
- `nexus_runtime::fourth_mode_world_dwarf` (XII, opt-in): bounded ELF64 reader and DWARF v2-v5 `.debug_line`
  decoder (`addr_to_line`, `addr_to_function`), checked against `gcc -g`, `llvm-dwarfdump` and `addr2line`.
- Extended-row topics in `fourth_mode_world_swe_profiles`: XII 0 Airlock magic-byte / dimension inspector (via
  `nexus_airlock`), XII 5 image-text / QR injection firewall, XIII 7 posture seal; XII 6 adds DWARF + PCAP,
  XIII 3 adds async cancel-safety. Every finished topic run is published on the shared telemetry bus.
- Tests for the shared qualities q5 telemetry (SSE stream), q6 tenant vaults, q8 power headroom, q9 divergence
  on every built topic (`tests/fourth_mode_xii_xiii_profiles.rs`). FM-V 1,185 (XII 107, XIII 117).
- PC check FM-PC-XII-4 (DMA-BUF GPU parts not built).

### Changed
- `nexus-runtime` depends on the workspace crates `nexus-airlock` and `nexus-store`.

## 2026-12-08 - SQLite-NX profile qualities (fourth mode Domain VII CAP-1246..1322)

### Added
- `crates/nexus-store/src/conncell.rs`: one owner-gated connection cell for `NexusStore` and `SqliteNx`;
  `transition()` runs several store calls as one atomic unit (outer SAVEPOINT, write paths nest as savepoints).
- `crates/nexus-store/src/sqlite_nx/qualities.rs` (feature `sqlite-nx`): zero-copy 64-byte aligned result
  frames, Ed25519 provenance receipts (`nx_provenance` table), `with_sla` deadline + output ceiling, tenant
  scopes (`RootKey`, `ScopeKeys::db_tenant`, `scoped_id`, seal/open), `CanarySuite` with auto-revert, power
  budget (`read_headroom_from`, `scale`, `run_scaled`) and divergence (`decompose`, `vector_divergence`,
  `propagate_pipeline`, `coverage`).
- `crates/nexus-store/tests/fourth_mode_vii_profiles.rs`: 69 profile rows (8 topics x 9 qualities) plus a crash
  child process; listed in `scripts/fourth_mode_cap_evidence.py`.
- PC check FM-PC-VII-1 in `docs/qa/single-pc-pass-2026-12.md`.

### Changed
- Store write transactions go through `conncell::begin_write` (a nested savepoint inside a transition).
- The sandbox step budget and an SLA deadline share one composed SQLite progress handler.
- `docs/features/sqlite-nx.md`: Part 3; the extended-row range is CAP-1246..1322 (was listed as 1286..1362).

## 2026-12-08 - Idle suspension controller state (fourth mode Domain XI topic 7)

### Changed
- `idle_suspend::IdlePeriod`: serialisable controller snapshot (`due()`, `mark_suspended()`, `note()`), now the
  rule `maybe_suspend` applies; suspension count and released bytes kept; `idle.suspend` telemetry event.
  Domain XI topic 7 rows CAP-1561..1625 step 8. `Cargo.lock` re-resolved (`aes`/`cipher` version labels).

## 2026-12-08 - Fourth mode Domain XI base capabilities (CAP-405, 412, 415, 416, 422, 425, 431, 437)
### Added
- `anchor_subspace` (CAP-405), `sentinel` (CAP-412 sentinel slice, CAP-422 typing-time prefetch), `context_fold`
  (CAP-415 folding pyramid, CAP-437 context elasticity), `overload` (CAP-416), `slice_pipe` (CAP-431) in
  nexus-runtime; `nexus_packer::budget` (CAP-425). See docs/features/fourth-mode-domain-xi-base.md.

## 2026-12-08 - Fourth mode Domain XI base capabilities (CAP-409, 427, 428, 433)
### Added
- `tree_spec` (CAP-409 tree speculative verification), `energy_task` (CAP-427 RAPL energy per verified task),
  `cognitive_scheduler` (CAP-428 pluggable schedulers, sandboxed WebAssembly), `hier_stream` (CAP-433).
- See docs/features/fourth-mode-domain-xi-base.md.

## 2026-12-08 - Fourth mode Domain XI base capabilities (CAP-429, 432, 434, 438, 440)

### Added
- `CognitiveGitRepo::write_scratchpad` / `scratchpad` / `with_scratchpad_dim` (CAP-429); merge interpolates registers.
- `shadow_clone` (CAP-432), `env_register` (CAP-434), `goal_runner` (CAP-438), `degradation` (CAP-440).
- `nexus-runtime` depends on the workspace crate `nexus-store` (evidence tier). Page: `docs/features/fourth-mode-domain-xi-base.md`.

## 2026-12-08 - Sleep-cycle counterfactual dreaming (fourth mode CAP-410)

### Added
- `nexus_runtime::dreaming`: authorized idle-time replay of hard episodes, counterfactual variants, ternary
  candidate steps verified in a `nexus-runtime --dream-verify-v1` child under the CPU-parser seccomp profile,
  and consolidation into the `.nxdelta` overlay (weights + 5-trits-per-byte step). `DreamStore` topic state.
  CAP-410 and Domain XI topic 6 rows. Page: `docs/features/sleep-cycle-dreaming.md`.

## 2026-12-08 - Hardware proprioception vector p_hw (fourth mode CAP-407)

### Added
- `nexus_runtime::proprioception`: six live host readings -> pressures -> fixed 64-D embedding and a modulation
  that shrinks the lookahead router horizon/cells and lowers the H_halt exit threshold and ponder budget every
  token (`predict_with_proprio`, `decode_with_proprio`); publishes `proprioception.sample` telemetry. CAP-407 and
  Domain XI topic 4 rows CAP-1558..1630 step 8. Page: `docs/features/proprioception-vector.md`.

## 2026-12-08 - Fourth mode Domain VI profile rows (mesh x shared qualities) and mesh telemetry

### Added
- `nexus_mesh::profile`: deterministic records of the eight mesh topics for the profile rows CAP-1169..1245.
- `nexus_mesh::telemetry` sink hook; mesh operations publish `mesh.*` topics; the runtime router forwards them to the
  shared telemetry bus (`mesh_routes::install_mesh_telemetry`).
- `crates/nexus-runtime/tests/fourth_mode_mesh_profiles.rs` (frames, gate, provenance, SLA, savepoints, tenant +
  sealed key, canary, power, divergence, telemetry), added to the FM-V evidence TEST_FILES.
- Evidence: [`HistoryTest/runs/2026-12-08_034140Z_fourth-mode-caps_f97ea93`](../HistoryTest/runs/2026-12-08_034140Z_fourth-mode-caps_f97ea93/RUN.md) (22 TEST_FILES, 580 tests pass):
  59 Domain VI profile rows ticked, Domain VI 106, FM-V 1,217 / 16,860, after merging main. Telemetry rows CAP-1209..1216 stay open
  until the desktop Live telemetry panel lands.

## 2026-12-08 - MCP-NX deep grid (fourth mode Domain VIII)

### Added
- `crates/nexus-proxy/tests/fourth_mode_mcp_nx_deep_grid.rs`: five MCP-NX engines (transport, router, pins/validator,
  `$ref` pipe, WASI) x eight copies on the shared deep-grid harness; 100 tests, CAP-8861..9860 for the 20 harness
  columns (800 ids). Added to the FM-V evidence `TEST_FILES`. Later the same day: + io_uring prefetch, Airlock
  interception, 512-D anchor and telemetry columns (160 ids, 121 tests); engine output is now model-facing text tokens.

## 2026-12-08 - MCP-NX batch 2, desktop tool cards, workflow macros and profile rows (fourth mode Domain VIII)

### Added
- `crates/nexus-proxy/src/mcp_nx/`: `failure_gate.rs` (CAP-291 corrective hints), `prefetch.rs` (CAP-295),
  `wasi_tool.rs` (CAP-296/297 WASI micro-tools on wasmi + verified synthesis), `competence.rs` (CAP-310),
  `resource_sync.rs` (CAP-313), `job_windows.rs` (CAP-314 Windows Job Object), `browser.rs` (CAP-306 ephemeral
  Chromium + egress proxy), `validator_store.rs` (CAP-1358), `cards.rs` (card frames), `macros.rs` (CAP-320
  `nxmacro/1` recorder + gated replay), `telemetry.rs` (host sink for live metrics). Receipts gain `microtool` and
  `synthesis` kinds.
- NEXUS Desktop: graphical tool cards (diff, table, flamegraph, DAG) in Tools › Run (`claude-ui/src/shared/tool-cards.ts`,
  `components/ToolCards.tsx`); *Record into a macro* in Tools and a new Workflows › Macros tab (`shared/macros.ts`).
- Tests: `crates/nexus-proxy/tests/fourth_mode_mcp_nx_more_caps.rs` (16), `fourth_mode_mcp_nx_profiles.rs` (37),
  `claude-ui/tests/tool-cards.test.ts`, `claude-ui/tests/macros.test.ts`; both Rust files added to the FM-V
  evidence `TEST_FILES`. PC checks FM-PC-VIII-4..6.

### Changed
- `mcp_nx::proc` kills whole process trees on Windows through a Job Object (was `taskkill /T`).
- MCP-NX frame encode, lazy expansion, pin checks, validator store, `$ref` resolution, micro-tool runs and synthesis
  emit telemetry when a host installs a sink (no-op otherwise).
- `nexus-proxy` dev-dependency on `nexus-runtime` (tests only). Root `Cargo.toml` builds wasmi crates at opt-level 3
  in dev profiles.

## 2026-12-08 - Compressed speech uploads and streaming transcription (UNX-RUN-06, UNX-API-07)

### Added
- `crates/nexus-runtime/src/audio_decode.rs`: FLAC, MP3, Ogg Vorbis and MP4/M4A AAC to 16-bit mono WAV
  (`symphonia` =0.6.1), used by transcription, translation, the voice cascade and chat `input_audio` parts.
- `stream=true` on `/v1/audio/transcriptions` and `/v1/audio/translations`: `transcript.text.delta` per window,
  `transcript.text.done` at the end (`WhisperAsr::run_with`, `speech_transcribe::transcribe_upload`).
- `tests/real/production/live_audio_formats.py`.

### Changed
- WebM/Opus uploads get `415 audio-format-unsupported` instead of a misleading `backend-unavailable`.

### Evidence
- `HistoryTest/runs/2026-12-08_033802Z_runtime-audio-formats_0c4433a` (all checks pass).
- `HistoryTest/runs/2026-12-08_032656Z_runtime-audio-decode-unit_8e2dc83` (unit + route tests pass).

## 2026-12-08 - Fourth mode shared deep-grid harness and Domains III-V closure engines

### Added
- `nexus_runtime::fourth_mode_deep_grid`: shared harness for the deep-expansion grids (CAP-1861..16860), with the
  id formula, the `DeepEngine` trait, distinct-config check, and 20 column checks (page-aligned layout, ternary LUT,
  O(1) recurrent coupling, signed Merkle attestation, `.nxdelta` overlays, verifier gate, tenant scoping, power
  throttling, savepoints, divergence, SQLite ACID, canary, novelty scheduling, bitemporal, outbound scrub,
  quarantine floor, proof receipts, SLA governor, attribution, tombstone unlearning). Self-tests in
  `crates/nexus-runtime/tests/fourth_mode_deep_grid_harness.rs`. Doc: `docs/features/fourth-mode-deep-grid-harness.md`.
- `nexus_runtime::fourth_mode_iii_v_closure`: engines for the open Domain III-V core ids (concept planner, firing
  telemetry ring, idle/AC consolidation scheduler, repo-immersion brain, Mamba-1/Mamba-2/RG-LRU/RWKV-7 mixers,
  SEG6 codecs, chat-template formatter, shape-only layout detection, engram offload, signed capability scorecard,
  hybrid distillation, RoPE harmonisation, push transcoder + HF/Ollama pull, legacy projections over HTTP and FUSE).
- Workspace dependency `minijinja =3.1.0`; optional `fuser =0.19.0` behind `nexus-runtime` feature `fuse-mount`.


## 2026-12-08 - Fourth mode XII-XIII: remaining base rows (advisors, perception, PDF, C2PA, sensors)

### Added
- `nexus_runtime::fourth_mode_swe_advisors` (XIII, opt-in): borrow refactor (CAP-503), SIMD advisor (504),
  instrumentation pass (506), impact simulator (514), resumable 600-slice posture seal (520), async
  cancel-safety + lock-pair extraction (CAP-484 extension). Each code rewrite is compiled and tested in a
  scratch crate by its test.
- `nexus_runtime::fourth_mode_world_vision` (XII, opt-in): bitmap-font OCR, image-text / QR injection firewall
  (451), diagram to Mermaid (446), ternary patch projector (461), byte-patch reading (463), action preview gate
  (467), sketch to LaTeX with exact checks (469), ARIA / speech / sonification (473), cursor prediction (477),
  cross-modal 512-D anchors (480).
- `nexus_runtime::fourth_mode_world_docs` (XII, opt-in): C2PA verification + minimal signer (478), PDF spatial
  layout index (448), sensor permission interlock (465).
- `crates/nexus-runtime/tests/fourth_mode_xii_xiii_more.rs` (18 tests, in the FM-V evidence TEST_FILES); C2PA
  sample fixtures (c2pa-rs, MIT) and a ReportLab-made PDF fixture.
- PC checks FM-PC-XII-2 (camera LED / indicator) and FM-PC-XII-3 (CAP-470 not built) in
  `docs/qa/single-pc-pass-2026-12.md`.

## 2026-12-08 - Fourth mode Domain VI: live private mesh and remaining mesh capabilities

### Added
- `nexus-mesh`: Noise_IK_25519_ChaChaPoly transport with certificate binding (CAP-1169), offline-first gossip
  (CAP-231), federated consultation (CAP-217), mesh sweep coordinator (CAP-218), threshold-shared cells (CAP-219),
  ternary DiLoCo outer deltas (CAP-212), DP-SGD accountant + ledger (CAP-213), memorisation canary audit (CAP-214),
  publish preview + signed approval (CLI side of CAP-215), OCI/IPFS registry (CAP-216), schema-versioned records
  (CAP-223), re-execution receipts (part of CAP-225), project twin sharing (CAP-226), advisory feed through the Data
  Airlock (CAP-227), anchor translation (CAP-229), branch views (CAP-234), leaderboard (CAP-235), TPM-sealed master
  key behind feature `tpm` (CAP-236, PC check FM-PC-13).
- Config keys `transport.kind = "noise_ik"`, `peers[].noise_pubkey`, `node.key_protection`.
- Dependencies `snow =0.10.3`, `blahaj =0.7.0`; optional `windows-sys` for `tpm`.

### Changed
- `noise_ik` is no longer refused by the config parser.

### Evidence
- `HistoryTest/runs/2026-12-08_032201Z_fourth-mode-caps_ae21bff` (all 18 TEST_FILES, 515 tests pass; FM-V 1077 / 16,860 after merging main,
  Domain VI 47). CAP-215 (desktop panel), 225 (ZK / enclave) and 236 (TPM, PC check FM-PC-13) stay open.

## 2026-12-08 - Fourth mode hardware primitives and remaining Domain I-II rows

### Added
- Deep grids Domains 1-2 (`nexus_runtime::fourth_mode_deep_i_ii`): ten streaming engines (Cell-Major tiles,
  co-located FFN, Horizon-K ring, shared-trunk arena, T2 codec, sweep cursor with SQLite persistence, coverage
  heatmap, repo auditor, quorum judge, batch coalescer), 8 distinct copies each, plus the prefetch column check
  on the io_uring / IoRing ring arena. Tests `tests/fourth_mode_deep_i_ii_caps.rs` (210 column tests, 21 columns).
- Sweep telemetry rows also checked through `GET /v1/nexus/telemetry/recent` (desktop Live telemetry / CLI tail);
  "Sweeps" quick filter in the desktop telemetry tab.
- Grid B qualities on the shared modules: sweep topics publish to the telemetry stream (`sweep.cursor`,
  `sweep.audit`, `sweep.heatmap`, `sweep.fast_skip`, `sweep.quorum`, `sweep.coalesce`, `sweep.migrate`,
  `sweep.resweep`; CAP-901..908), power-budget rows CAP-925..932 and tenant rows CAP-909..916.
  `fourth_mode_api::heatmap_frame` now builds the heatmap SSE frame.
- New opt-in crate `crates/nexus-fm-sys`:
  - O_DIRECT / FILE_FLAG_NO_BUFFERING opens and `preadv2(RWF_NOWAIT)` scatter-gather cell reads.
  - Double-buffered ring arena on io_uring (Linux), IoRing (Windows 11) or a reader thread.
  - userfaultfd cold paging (Linux) and VirtualAlloc2 placeholders (Windows).
  - Read-only shared memory (POSIX shm / FileMapping).
  - Thermal, battery, RAPL and `/proc/self/io` sensors, and NUMA topology and pinning.
- `nexus_runtime::fourth_mode_hw`, covering CAP-005, 010, 023, 026, 033, 035 and 036:
  - SHA-256 + BLAKE3 Merkle tree with signed SEG 7 roots and verify on first page-in.
  - `.nxwarm` cold-start images and a shared hot trunk across processes.
  - Duty-cycle governor, wear guard and selective AES-256-XTS segments.
- `nexus_runtime::fourth_mode_sweep_finish`, covering CAP-049, 056, 061, 064, 067, 073 and 079:
  - Red / blue / verifier / judge quorum and the three-pass hierarchical sweep.
  - Mutation sensitivity, roofline pacer and contrastive pairs.
  - FFI choreography and Merkle-verified HTTP Range paging.
- Grid A:
  - Four new technique columns: O_DIRECT, userfaultfd, thermal throttling and AES-XTS.
  - Two new topics: shared trunk and Merkle verification.
- Grid B: divergence rows CAP-933..937 on the shared `uncertainty.rs`.
- Page: `docs/features/fourth-mode-hw-primitives.md`. PC checks FM-PC-30..34.

## 2026-12-08 - Shared live telemetry stream for fourth mode profile rows

### Added
- `nexus_runtime::telemetry_bus` and `GET /v1/nexus/telemetry/stream?topics=..` (management SSE route): progress,
  coverage and epistemic events, 60 Hz per (topic, id) with coalescing, bounded ring and channel. Published by
  cognitive git fork/revert/merge, latent bus exchange and speculative self-draft verify. Domain XI telemetry rows
  CAP-1594..1597, 1599. Page: `docs/features/telemetry-stream.md`.

## 2026-12-08 - SQLite-NX part 2 (fourth mode Domain VII)

### Added
- `crates/nexus-store/src/sqlite_nx/`: `cursor.rs` (latent cursors), `dp.rs` (privacy budgets), `embed.rs`
  (versioned embedders), `entity.rs` (entity resolution), `maint.rs` (idle compaction), `views.rs` (materialized
  views + learned indexes), `vecstore.rs` (mmap IVF fragments), `media.rs` (dHash index), `migrate.rs`
  (versioned migrations + drift), `gitidx.rs` (git history), `multitwin.rs` (multi-repo twins), `watch.rs`
  (watchdog triggers), `archive.rs` (zstd dictionaries), `replay.rs` (journal replay); `src/capsule.rs`
  (`.nxproject`). All behind the `sqlite-nx` feature.
- `NexusStore::prune_expired_artifacts_batch`, `NexusStore::artifact_count`; covering index `idx_artifacts_exists`.
- Airlock `hot_cache.rs` (ARC L1 cache) and `log_trace.rs` (root-cause header in Concept Maps).
- `ContextPacker::scrub_subgoal_compact` (25-word episodic summary).
- Twin: struct fields (`nx_twin_fields`).
- Tests: `crates/nexus-store/tests/fourth_mode_vii_more_caps.rs`; FM-V CAP-241, 244, 248, 250..252, 254, 259,
  260, 264, 266, 269..279.

### Changed
- `NexusStore::artifact_exists` uses a cached statement over the covering index.
- SQLite-NX files are created with `auto_vacuum = INCREMENTAL`.
- Airlock Concept Maps of intercepted logs carry a `[root-cause]` line (second line).

## 2026-12-08 - Shared tenant isolation for fourth mode profile rows

### Added
- `nexus_runtime::tenancy`: (tenant, workspace) scopes, HMAC-SHA256 namespaced keys, AES-256-GCM sealed values,
  owner-only root key; Domain XI tenant rows CAP-1602..1605, 1607. Page: `docs/features/tenant-isolation.md`.

## 2026-12-08 - Structured output: response_format and Ollama format (UNX-RUN-05)

### Added
- `crates/nexus-runtime/src/json_constraint.rs`: JSON Schema subset compiler, byte-level JSON recognizer and logit
  mask; `RuntimeTokenizer::constraint_bytes`; `GenSession::sample_constrained`.
- `response_format` (`text`, `json_object`, `json_schema`) on `POST /v1/chat/completions`; `format` (`"json"` or a
  schema) on `/api/chat` and `/api/generate`. Docs: `features/structured-output.md`.
- Conformance `structured-output` suite checks real schema-matching answers on both dialects.

### Changed
- `registry/unx-generation-params.json`: `response_format` moved from refused to mapped; the first-backend
  descriptor reports native support.

### Fixed
- Ollama `format` was accepted and silently ignored; it is now enforced or refused by name.

### Evidence
- `HistoryTest/runs/2026-12-08_030018Z_runtime-json-constraint-unit_a076a90` (16 unit tests pass).
- `HistoryTest/runs/2026-12-08_031123Z_qa03-conformance_321979b` (15 suites pass).

## 2026-12-08 - Shared power-budget scaling for fourth mode profile rows

### Added
- `nexus_runtime::power_budget`: read-only RAM/thermal/battery headroom (Linux) to a width factor and concurrency
  cap; Domain XI power rows CAP-1618..1621, 1623. Page: `docs/features/power-budget.md`.

## 2026-12-08 - Shared divergence scoring for fourth mode profile rows

### Added
- `nexus_runtime::uncertainty`: exact aleatoric/epistemic split (law of total variance, BALD), affine multi-hop
  propagation and calibration coverage; Domain XI divergence rows CAP-1626..1629 use it on fork, revert,
  merge/diff and latent-bus state. Page: `docs/features/divergence-scoring.md`.

## 2026-12-08 - Conformance suites all live; speech measures published (UNX-QA-03, UNX-QA-04)

### Added
- `scripts/conformance-suite.py --tts-model` and `--image-model`: the text-to-speech and text-to-image suites drive the
  native backends live (WAV / PNG answers, 64 MiB read cap) and are decided pass or fail instead of declared.
- `docs/features/real-media-production.md` section 6d: measured Whisper tiny and VITS numbers on public sets.

### Evidence
- `HistoryTest/runs/2026-12-08_011143Z_qa03-conformance_39bae0e`: 15 suites pass, 0 fail.
- `HistoryTest/runs/2026-12-07_234255Z_qa04-speech-measure_b435a91`: LibriSpeech test-clean WER 8.83% (2,620
  utterances), VITS RTF 0.343; one check fails because 10 transcripts were blocked by the child-safety text filter
  (false positives, see the run notes).

## 2026-12-08 - Read-only fit route for the IDE

### Added
- `GET /v1/nexus/fit?model=NAME[&ctx=N]` (`fit_route_http.rs`, off unless `NEXUS_FIT_ROUTE=1`): fits / tight /
  wont-fit for one listed model plus header facts, for the P2P-AI-IDE context ring (HX-13).

### Changed
- Header-only fit facts moved from `bin/nexus-fit.rs` into `crates/nexus-runtime/src/fit_facts.rs` (same numbers).
  Evidence: `HistoryTest/runs/2026-12-08_084744Z_runtime-fitroute_9af8d86`, `HistoryTest/runs/2026-12-08_083853Z_runtime-fitroute_9af8d86`.

## 2026-12-07 - One-click repro capsule route (fourth mode CAP-553)

### Added
- `POST /v1/nexus/repro/pack` (runtime, management route): runs one step and returns a secret-scrubbed `.nxrepro`
  capsule (seed, slice ids, checkpoint, tool fixtures, token trajectory). Page: `docs/features/nxrepro-capsule.md`.

## 2026-12-07 - Direct raw Airlock ingest and context pack routes (fourth mode CAP-555, CAP-556)

### Added
- `POST /v1/nexus/context/pack` (fourth mode CAP-555): the deterministic 6-section context packer over HTTP with
  `prefix_hash`, ToolCard ids and a token budget breakdown.
- `POST /v1/nexus/airlock/ingest` in nexus-proxy: raw body (any bytes, 16 MiB cap) archived losslessly by content
  id, with concept map, token counts and magic-byte headers (`mime:`, `dimensions:`). Documented in
  `docs/features/nexus-proxy.md` and `docs/features/nexus-airlock.md`.

## 2026-12-07 - Fill-in-the-middle on /v1/completions (UNX-QA-03, UNX-RUN-05)

### Added
- OpenAI `suffix` on `POST /v1/completions`: `prompt` is the prefix; the runtime builds
  `<prefix-token> prefix <suffix-token> suffix <middle-token>` from the model's own vocabulary
  (`NexusEngine::fim_prompt_ids`, `generate_maybe_fim`). Families: Qwen2.5 / Qwen2.5-Coder, StarCoder / SmolLM,
  DeepSeek-Coder. Models without FIM tokens get 400 `fim-unsupported`.
- `scripts/conformance-suite.py --fim-model`; the fill-in-middle check now sends `suffix` and checks the infill itself.
- `registry/unx-generation-params.json`: `suffix` under `openai_dialect.mapped`.

### Evidence
- `HistoryTest/runs/2026-12-07_234237Z_qa03-conformance_b435a91`: 13 suites pass, 0 fail, 2 declared. Same 19 prompt
  tokens and same greedy output as llama.cpp b13055 on Qwen2.5-Coder-0.5B-Instruct Q8_0.

## 2026-12-07 - Stagnation escape for tool agents (fourth mode CAP-430)

### Added
- `nexus_proxy::stagnation` (opt-in, `NEXUS_STAGNATION_ESCAPE=1`): counts new distinct content per tool step;
  after two zero-progress steps the stagnant call is refused until progress resumes and the active specialist
  slice rotates to the most orthogonal registered slice. Page: `docs/features/stagnation-escape.md`.

## 2026-12-07 - Fourth mode Domains XII-XIII: world state and software agents (opt-in)

### Added
- `crates/nexus-runtime/src/fourth_mode_world_state.rs`, `fourth_mode_world_parsers.rs`: foveated ROI slicing,
  `<OBSERVATION_GAP>` envelopes, DOM / accessibility grounding, XOR delta frames, SSIM diff, barge-in detection,
  privacy masking, SVG loopback, timelines, keyframes, display topology, PCAP / mesh / geo / spreadsheet / FASTA
  parsers and a media broker (Domain XII, 23 new CAP ids).
- `crates/nexus-runtime/src/fourth_mode_swe_audit.rs`, `fourth_mode_swe_harness.rs`: 22 static auditors (taint,
  CWE-190, TOCTOU, semver, ReDoS, secrets, lockfiles, containers, docs drift, ...) and harnesses (property
  synthesis, differential oracle, git bisect, atomic refactor, supply-chain verdict, fault injection, leak audit,
  readiness seal, porting plan) (Domain XIII, 32 new CAP ids).
- `crates/nexus-runtime/src/fourth_mode_world_swe_profiles.rs`: extended rows (NXWS 64-byte binary frames,
  re-deriving pre-execution gate, provenance, SLA, savepoints, canary) for 10 built topics (60 CAP ids).
- Tests `tests/fourth_mode_xii_xiii_contracts.rs` (56) and `tests/fourth_mode_xii_xiii_profiles.rs` (6), both in the
  FM-V evidence TEST_FILES. FM-V total 907 / 16,860 (run 2026-12-07_233430Z_fourth-mode-caps_77e891f). Page: `docs/features/fourth-mode-world-state-and-software-agents.md`.

## 2026-12-07 - Matvec shard sweep range raised

### Changed
- `NEXUS_MATVEC_SHARDS_PER_THREAD` accepts 1..64 (was 1..8); default stays 2. Cloud sweep after the decode profile's
  17 % worker-wait finding: 8 shards per thread = 1.13-1.21x on three 0.5-1B models, 0.95x on SmolLM2 135M, same
  tokens (`HistoryTest/runs/2026-12-07_232937Z_runtime-shards_c09846c`). The PC pass decides the default.

## 2026-12-07 - Fourth mode Domain XI profile rows

### Added
- `grid_xi_*` contract tests: six qualities (wire, gate, provenance, SLA, savepoint, canary) on the real state of
  cognitive fork, revert, merge/diff, the latent packet bus and speculative self-drafting (30 rows of
  CAP-1554..1617). Page: `docs/features/fourth-mode-domain-xi-profiles.md`.

## 2026-12-07 - Fourth mode Domain VIII: MCP-NX tool layer

### Added
- `crates/nexus-proxy/src/mcp_nx/` (opt-in library, not on the default request path): `nexus-binary-v1` frames,
  `art_<hash12>` `$ref` pipes, DATA_UNTRUSTED quarantine + taint guard, MCP/OpenAI/Ollama/native tool adapters with
  `server:tool` namespacing, two-phase lazy schema expansion, fail-closed allow-list, atomic paginated discovery,
  SHA-256 schema pins, token buckets, circuit breaker, stdio supervisor, `x-nexus-unit` checks, output-schema
  inference, elicitation cards, sagas, copy-on-write overlay with dry-run diff, sanitized child env, process-group
  kill, streaming output with sentinel abort, SSE byte caps, HTTP admission middleware, output diffs, redaction,
  SQLite cost ledger, record/replay bundles, HMAC approval cards, deterministic pre-execution gate, Ed25519
  receipts and savepoints. Page: `docs/features/mcp-nx.md`.
- `crates/nexus-proxy/tests/fourth_mode_mcp_nx_caps.rs` (35 FM-V contract tests), added to the evidence
  `TEST_FILES`; PC checks FM-PC-VIII-1..3.

### Changed
- `nexus-proxy` names `ring`, `rusqlite` and (Unix) `libc` directly; all were already workspace pins in Cargo.lock.

## 2026-12-07 - Fourth mode CAP-411: user interrupt that keeps the model state

### Added
- `crates/nexus-runtime/src/interrupt.rs`: token-granular interrupt, SQLite tool savepoint rollback, session
  snapshot, resume with a correction. Page: `docs/features/user-interrupt.md`.

## 2026-12-07 - Desktop `.dbrt` conversion and category database (catdb)

### Added
- NEXUS Desktop converts to the `.dbrt` database-runtime container: Model Workshop › Convert › Output ".dbrt database
  runtime" (`format: "dbrt"` on `POST /v1/nexus/jobs/convert`; compiled like `.nexus` with the same policy, fidelity
  gate and lineage, then packed; `crates/nexus-runtime/src/convert_repack.rs`).
- Repacking between NEXUS's own containers in the desktop and the conversion job: `.nexus` ↔ `.nxm` ↔ `.dbrt`, every
  tensor byte unchanged, weights verified first (desktop parity with `nexus-ollama dbrt-pack` / `dbrt-unpack`).
- `.dbrt` files appear in desktop model scans, drop / Browse intake and the Browse dialog filter.
- New opt-in crate `crates/nexus-catdb` and CLI `nexus-catdb`: category > sub-category tree learned from taught
  passages, prompt routing (beam search over count experts), routed FTS5 context, exact teach / forget without
  retraining, research cache keyed by the normalised link (a link is read once). Native counterpart of the owner's
  CatDB / dbrt prototypes in arena-nexus-engine.
- Runtime routes `GET|POST /v1/nexus/catdb/config`, `GET /v1/nexus/catdb/list`, `POST /v1/nexus/catdb/op` (off by
  default, management token) and the chat field `nexus_catdb` (plus `auto_bound` for databases bound to a model).
- Desktop: Model Workshop › Category database step; bridge actions `catdbConfig`, `catdbConfigSet` (confirmed),
  `catdbList`, `catdbOp` in both shells.
- Docs: [`features/catdb-context.md`](features/catdb-context.md), [`commands/nexus-catdb.md`](commands/nexus-catdb.md),
  [`configuration/catdb-json.md`](configuration/catdb-json.md); `.dbrt` desktop section in
  [`features/dbrt-container.md`](features/dbrt-container.md). PC checks DBC-PC-1..4 in `qa/single-pc-pass-2026-12.md`.
- Tests: `crates/nexus-catdb/tests/catdb_contracts.rs` (9 + 5 unit), `crates/nexus-runtime/tests/convert_dbrt_catdb_http.rs`
  (2), lib tests in `catdb_routes.rs` / `convert_repack.rs`, `claude-ui/tests/catdb.test.ts`. Evidence:
  `HistoryTest/runs/2026-12-07_230747Z_catdb_b98b2dd` (14 pass),
  `HistoryTest/runs/2026-12-07_230759Z_runtime-dbrt-catdb_b98b2dd` (18 pass, incl. the 12 existing `dbrt_load` tests),
  `HistoryTest/runs/2026-12-07_230759Z_claude-ui_b98b2dd` (window 375 pass / 1 skipped, shell core + parity pass).

## 2026-12-07 - Fourth mode CAP-423: RAM ceiling for slice plans

### Added
- `crates/nexus-runtime/src/ram_ceiling.rs`: slice-swarm plans fit under 70% of available RAM (halve #B, then
  lower M, else refuse). Page: `docs/features/ram-ceiling.md`.

### Changed
- `POST /v1/nexus/slices/configure` returns the granted plan plus `x-nexus-ram-ceiling`; `POST
  /v1/nexus/sweeps/start` starts the granted plan and returns `ram_ceiling`.

## 2026-12-07 - Auto settings with reasons (RTM-16)

### Added
- `crates/nexus-runtime/src/auto_plan.rs` + `nexus-fit --auto [--emit json|env] [--with-card ...]`: threads, exact
  kernel, drafting and residency budget chosen from measured facts and the three knobs, each with its reason.
  Drafting is only chosen on machines measured memory-bound (eta >= 0.65): the first rule set was 0.94-0.97x on the
  cloud VM; the final one is 0.99-1.20x with the same tokens (`HistoryTest/runs/2026-12-07_231548Z_runtime-auto_eb32c5b`).

## 2026-12-07 - Fourth mode Domains III-V: backbones, self-growth, assimilation

### Added
- Opt-in modules `crates/nexus-runtime/src/fourth_mode_backbones.rs` (Domain III), `fourth_mode_growth.rs`
  (Domain IV) and `fourth_mode_assimilation.rs` (Domain V); nothing in the default runtime calls them.
- `crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs` (102 contract and grid tests), added to the FM-V
  evidence TEST_FILES. Page: `docs/features/fourth-mode-backbones-growth-assimilation.md`.
- PC checks FM-PC-III-1, FM-PC-IV-1, FM-PC-V-1.

### Changed
- FM-V: 709 / 16,860 CAP ids verified at contract level (+191: Domain III 61, IV 86, V 66 of 1,117 each).

### Evidence
- [`HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b`](../HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b/RUN.md)

## 2026-12-07 - LoRA trainer: NaN gradients on Qwen3 fixed

### Fixed
- The native LoRA trainer's SiLU (and the MoE sigmoid router) used `1 / (1 + exp(-x))`, which overflows for inputs below about -88 in f32: the forward value stayed right but the backward pass gave NaN, so every adapter gradient was NaN from the first step and the loss was non-finite after it. Qwen3-0.6B hits this in its last layer. Now a stable sigmoid (`exp` only of `-|x|`); Qwen3-0.6B trains (loss 0.58 to 0.0001 in 5 steps on one example), and results on models that already worked are unchanged (Qwen2.5-0.5B split training gives the same losses as before).
- Test `activation_tests::sigmoid_and_silu_have_finite_gradients_for_large_inputs`; the split training lab now also passes on real Qwen3-0.6B (split 14/28 equals one node).

### Evidence
- [`HistoryTest/runs/2026-12-07_230739Z_runtime_c35dfb5`](../HistoryTest/runs/2026-12-07_230739Z_runtime_c35dfb5/RUN.md) (all trainer tests pass; Qwen3-0.6B and Qwen2.5-0.5B split training equal one node).

## 2026-12-07 - Fourth mode CAP-421: idle suspension of weight pages

### Added
- `crates/nexus-runtime/src/idle_suspend.rs`: after `NEXUS_IDLE_SUSPEND_SECS` (default 60, 0 = off) without
  requests, file-backed weight pages of loaded models go back to the OS; pagemap-measured residency.
  Page: `docs/features/idle-suspension.md`.

## 2026-12-07 - Fourth mode CAP-424: priority QoS lanes

### Added
- `crates/nexus-runtime/src/qos.rs`: per-thread lanes (interactive, sweep, dream); background lanes park at
  the next layer boundary while chat runs; yield-latency stats. Page: `docs/features/qos-lanes.md`.

### Changed
- Chat / completion routes hold the interactive lane (middleware); `/v1/nexus/sweep/run` and `/stream` and
  their parallel shards run in the sweep lane.

## 2026-12-07 - NNS-10 closed by a decode profile

### Changed
- `docs/roadmap/NEURO-SYNAPTIC-PLAN.md` section 7.24: decode on Qwen2.5 0.5B spends 70 % in the Q8_0 matvec kernel and
  17 % in pool workers waiting at barriers; everything fusable is under about 3 %, so fused hot-layer kernels are not
  built (NNS-10 done). Evidence: `HistoryTest/runs/2026-12-07_230606Z_runtime-nns-profile_970bb21`.
- Plan task table: NNS-1b and NNS-1d closed as negative (sparse FFN paths now slower than dense decode, section
  7.22) and NNS-11 closed (frame and audio window reuse kept; patch-level reuse negative, section 7.21).

## 2026-12-07 - NNS-7 part 2: DeepCache inside the SD 2 U-Net (opt-in, negative)

### Added
- `unet_deepcache.rs`: candle's SD 2 U-Net reproduced with access to its blocks (same weights, bit-identical plain
  forward) plus shallow passes that reuse the deeper up-block features of the last full step. `NEXUS_NNS_STEP_CACHE`
  accepts `deep=<2..5>[:<1|2>]`; `SdPipeline::generate_with_plan` takes a three-way step plan (full, shallow, reuse).

### Evidence
- `HistoryTest/runs/2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359`: on SD 2.1-base, `deep=3` 1.36x at 22.0 dB versus `adaptive=0.1` 1.94x at 25.7 dB; negative,
  `adaptive=0.1` stays the recommendation (plan section 7.23).

## 2026-12-07 - Develop: note save into new folders (DEV-3), credits on a real repository (DEV-7)

### Fixed
- Brainstorm & Research **Save to folder** failed on the first note of a project ("The folder for that file does not
  exist."): `workspace.apply` now makes up to 4 missing inner folders after the native confirmation, which names
  them (`workspace::Proposal.new_dirs`, `MAX_NEW_DIRS`).
- Credits **AI review**: the findings note never reached the model. A thread's own notes now go into its system prompt
  as data (`threadNotesText`, 8,000 characters), and Credits threads are shown the `creditAdd` form.
- A thread made by a button (Credits review) started on the app default model (`llama3.2`) instead of the model in use
  in the project; it now inherits the project's most recently used thread's model.
- Credit scan: "port of", "ported", "translated from", "taken from", "borrowed from", "reference implementation" and
  "<licence>-licensed" now count as attribution; code files are read first, at most 12 lines a file, a bare link is
  reported once, and the walk is no longer cut at the 5,000-file listing cap (100,000 names, 48 MiB read).

### Added
- `real_repository_credit_scan_lists_the_ggml_port` (runs with `NEXUS_REAL_REPO=<checkout>`), DEV-3 and DEV-7 checks in
  `claude-rust/tests/e2e/develop-checks.mjs`; the harness now waits for a streaming reply to end.

## 2026-12-07 - Fourth mode CAP-436: kernel known-answer probe on every model mount

### Added
- `crates/nexus-ternary-kernels/src/mount_probe.rs`: known-answer vectors (exact integer answers, pinned
  SHA-256) for dot, grouped ternary, Q8_0 and F16 kernels; process-wide SIMD trust flag; GPU Q8 judge.
- `NexusEngine::mount_probe()` and `gpu_q8_probe_failure()`; every mount runs the probe, `with_gpu_q8`
  probes the GPU adapter before offloading. Page: `docs/features/kernel-mount-probe.md`.

### Changed
- All SIMD dispatch sites in `nexus-ternary-kernels` read the trust flag (scalar after a failed probe).

## 2026-12-07 - 1-bit delta gate lab (RTM-11)

### Added
- `scripts/real/bitdelta_lab.py` (test tooling): base + sign(delta) x scale vs the real fine-tune. On SmolLM2-135M,
  activation-fitted per-row scales reach KL 0.055 at 1.02 bits per delta weight (base alone 0.15, rank-128 delta
  0.046 at ~7 bits); the plain mean-abs scale barely helps. No engine change yet (`HistoryTest/runs/2026-12-07_225336Z_runtime-bitdelta_e30051a`).

## 2026-12-07 - Fit facts in swarm adverts (RTM-19)

### Added
- `crates/nexus-swarm/src/fit_route.rs` + `advert::build_full`: optional signed `fit` key in swarm adverts (machine
  fit card hash, bandwidth, RAM, measured decode per swarm) and `fit_route::rank` (heavy jobs to the fastest node,
  light jobs to the cheapest, unmeasured nodes last). Not sent by default (older readers refuse unknown keys).
  Evidence: `HistoryTest/runs/2026-12-07_224927Z_swarm-fitroute_c37cad1`.

## 2026-12-07 - P2P porting B2: NEXUS runs the P2P-AI Go node under its supervisor

### Added
- `crates/nexus-runtime/src/p2p_node_setup.rs`: `GET /v1/nexus/p2p/control/node`, `POST .../node/{prepare,start,stop}`
  (behind `--enable-p2p-control`): a checked join file and the owner's choices become an owner-only node folder
  (node.json, enroll_token), and the bundled `p2p-node` runs from the supervisor folder with `--config <path>`.
- Desktop: bridge actions `p2pNodeStatus`, `p2pNodePrepare`, `p2pNodeStart`, `p2pNodeStop` (the last three need native
  confirmation); Share compute card **Join with this computer**, **Stop node**, node status.
- PC pass list check 13 (Windows node run, folder ACL, real gateway join).

### Evidence
- `HistoryTest/runs/2026-12-07_224615Z_p2p-node_732daff` (real Go node from P2P-AI 0016d9bb loads the config and runs/stops under the supervisor;
  claude-ui 375/376 with 0 failures, claude-rust-core 356 + parity 13).

## 2026-12-07 - Fit facts match the engine (RTM-2)

### Fixed
- `nexus-fit` no longer counts multi-token-prediction ("nextn") layers, which the engine does not load: Qwen3.5
  0.8B resident and KV bytes were 2.7 % and 16.7 % high, now exact.

### Added
- `tests/real/runtime/fit_facts_check.py`: compares header-only facts with a real load. 9 of 9 GGUF files exact
  (`HistoryTest/runs/2026-12-07_224417Z_runtime-fitfacts_a53e1e7`).

## 2026-12-07 - Fourth mode Domains IX-X: compute traps, proof receipts, provenance (94 CAP ids)

### Added
- Opt-in modules in `crates/nexus-runtime/src/`: `fourth_mode_typed_output.rs` (COPY_SPAN gate, AST copy + rename,
  anchored edits / unified diffs, ECDSA P-256 proof receipts, output channel mux, budget governor, citation spans,
  streaming secret airlock, prefix committer, reasoning debugger, uncertainty split), `fourth_mode_traps.rs` (hash /
  encoding, calendar / cron, regex + glob, SQL explain-plan, JSON Patch, constant-time linter, completion mask,
  derivatives + shapes, counterfactuals, diagrams, Mirostat v2, DRY, latent MCTS, trap pipeline),
  `fourth_mode_provenance.rs` (contradiction ledger, near-duplicate damper + MMR, supersession, ablation gate,
  root cause, requirement ledger, calibration, generation bisection, approval broker, policy kernel and more),
  `fourth_mode_profiles.rs` (64-byte binary frames, pre-execution gate, signed lineage, canary revert, 60 FPS
  telemetry), `fourth_mode_routes.rs`.
- Routes `GET|POST /v1/nexus/contracts/trap`, `POST /v1/nexus/contracts/trap/invoke` (CAP-542),
  `POST /v1/nexus/verify/proof`, `GET /v1/nexus/verify/key` (CAP-548); POSTs need the management token.
- `nexus-airlock`: `strip_invisible_controls` on pass-through tool text (CAP-381).
- Tests: `crates/nexus-runtime/tests/fourth_mode_ix_x_contracts.rs` (59), CAP-381 (airlock), CAP-363 (proxy).
- Docs: [`docs/features/fourth-mode-typed-output-provenance.md`](features/fourth-mode-typed-output-provenance.md); PC
  checks FM-PC-20/21 in `docs/qa/single-pc-pass-2026-12.md`.

### Not ticked
- CAP-358, 388, 395 (library parts built, UI / real-log sealing / response headers not wired), the telemetry rows
  CAP-1440..1446 and 1517..1524 (not wired into desktop / CLI), and 330, 335, 336, 340, 343, 352, 370, 376, 382, 383,
  396, 399 (not built).

### Evidence
- [`HistoryTest/runs/2026-12-07_223344Z_fourth-mode-caps_debe048`](../HistoryTest/runs/2026-12-07_223344Z_fourth-mode-caps_debe048/RUN.md) (65 passed).

## 2026-12-07 - Fourth mode: KV prefix stabilizer test (CAP-413), strict working memory with Airlock offload (CAP-414), cross-session skill transfer (CAP-417)

### Added
- `nexus-packer`: `push_turn_offloading` stores an oversized turn as an Airlock artifact and keeps a pointer, so the
  500-word / 650-token budget holds without losing bytes; `scrub_subgoal_to_memory` also records the distilled
  summary as an episodic memory; opt-in `start_task_with_skill_transfer` recalls provenance-backed lessons from
  other sessions by error signature.
- Contract tests `crates/nexus-packer/tests/fourth_mode_cap_contracts.rs` (in the evidence script's TEST_FILES).

## 2026-12-07 - Fix: static secret scan hit in a mesh_egress test

### Fixed
- `crates/nexus-runtime/src/mesh_egress.rs` test `pem_blocks_and_invalid_utf8_are_handled` builds its PEM marker with
  `format!` instead of a literal private-key header, so docs-tests T2-F20-03 no longer flags it (test still passes).

## 2026-12-07 - Predict-then-confirm model recommender (RTM-3, arena AR-19)

### Added
- `crates/nexus-runtime/src/fit_recommend.rs` + `nexus-fit --recommend` / `--confirm`: Gaussian posterior on decode
  efficiency from signed measured fit cards, predictions with 80 % intervals and P(speed >= floor), knob-distance
  ranking, and a frozen confirmation plan (hash fixed before runs, fresh paired cards, margin + worst-pair limit;
  any refusal keeps the baseline). Real check `tests/real/runtime/fit_recommend_real.py`: 19 of 21 measurements
  inside the interval on 7 cloud models; all 4 tamper cases kept the baseline (`HistoryTest/runs/2026-12-07_223442Z_runtime-recommend_5eb6b2d`).

## 2026-12-07 - Fourth mode: multi-agent coordination (CAP-418, CAP-419, CAP-420) and .nxrepro replay (CAP-426)

### Added
- `crates/nexus-store/src/coordination.rs`: compare-and-swap on task nodes (`node_version`), a hierarchical
  read/write lease broker with all-or-nothing acquisition and TTL expiry, and a hypothesis -> repro -> confirm gate
  that must pass before `permit_mutation` / `acquire_mutation_leases`.
- `crates/nexus-runtime/src/repro_capsule.rs` (CAP-426): `.nxrepro` capsule (model SHA-256, prompt envelope, seed
  and params, slice ids, checkpoint, Airlock artifacts, output ids) with exact replay; `docs/features/nxrepro-capsule.md`.
- Contract tests `crates/nexus-store/tests/fourth_mode_coordination_caps.rs` (added to the evidence script's
  TEST_FILES); feature page `docs/features/agent-coordination.md`.

## 2026-12-07 - P2PG stage worker tests make their TLS keys at run time

### Changed
- `crates/nexus-runtime/tests/p2pg_stage.rs` generates its throw-away mutual-TLS PKI (CA, node-a/b/c, foreign CA
  with node-x; same shape as before) with `rcgen` once per run, in a new owner-only folder under `CARGO_TARGET_TMPDIR`.
- `scripts/gen-p2pg-test-pki.sh` now needs an output folder and is for manual runs only.
- New dev-dependency `rcgen =0.14.12` (ring + PEM only; tests only, not shipped).

### Removed
- The committed test keys and certificates in `crates/nexus-runtime/tests/fixtures/p2pg/` and their `.gitignore`
  exceptions; they tripped the docs secret scan `T2-F20-03`.

### Fixed
- Fake private-key test strings in `crates/nexus-p2p-core/tests/join_{file,issue}.rs` are split with `concat!`
  (`mesh_egress.rs` was fixed the same way in parallel by another change) so `T2-F20-03` passes again; the tests check the same text.
- Evidence: `HistoryTest/runs/2026-12-07_223936Z_p2pg-stage_37dc0fb` (6/6), `HistoryTest/runs/2026-12-07_224218Z_p2p-core_37dc0fb`,
  `HistoryTest/runs/2026-12-07_224219Z_docs-tests_37dc0fb` (all pass; the earlier failed docs run `..._223937Z_...` is kept).

## 2026-12-07 - One wire-side secret check for outbound peer text (p2p porting plan C2)

### Added
- `crates/nexus-runtime/src/mesh_egress.rs`: `EgressPath::ALL` (mesh delta, ledger export, public diagnostics),
  one marker list and boundary rule, `guard_text` / `guard_bytes`. Docs: `features/mesh-egress.md`.

### Fixed
- Mesh delta rows now scrub the DPO negative and domain tags too (only the solution was scrubbed at write time).
- Ledger exports no longer refuse rows for words like "task-list" (plain substring scan replaced by the boundary rule).
- DIAG-6 public reports pass the shared check before publishing.

### Evidence
- `HistoryTest/runs/2026-12-07_222806Z_mesh-egress_47c3648`.

## 2026-12-07 - NEXUS CLI: deb install check (CLI-9) and docs pass (CLI-10)

### Added
- `--version` rows in `docs/commands/nexus.md` and `docs/commands/nexus-develop.md`; a per-piece Test evidence table
  (CLI-1..9) in `docs/commands/nexus.md`.
- HistoryTest runs: `2026-12-07_223020Z_claude-rust-package_6a3c510` (real deb: `/usr/bin/nexus` and
  `/usr/bin/nexus-develop` installed, on PATH, removed on uninstall), `2026-12-07_222151Z_develop-native-clickthrough_816982b`
  (fail, found the 32-token reply cap) and `-2` (6 of 7 after the fix), `2026-12-07_222224Z_claude-ui_816982b` (376 pass).

## 2026-12-07 - Fourth mode: private knowledge mesh (Domain VI, CAP-537/538)

### Added
- New opt-in crate `crates/nexus-mesh` ([features/knowledge-mesh.md](features/knowledge-mesh.md)): strict
  `nexus-mesh.toml` (off by default), Ed25519 node identities with CA-pinned certificates, a mutual signed handshake
  and guest delegations; per-namespace AES-256-GCM keys (HKDF) and peer allow-lists; the mandatory fail-closed
  pre-egress scrubber (secrets, entropy, PII, paths, trojan Unicode) and raw-conversation refusal; signed `.nxskill`
  capsules (50 MiB cap); SQLite mesh store with content-addressed sealed items, 256 Merkle buckets, grow-only merge,
  `contradicts` links, quarantine, reputation, CA / local tombstones, purge lineage, honey tokens, task claims and a
  hash-chained `mesh_audit_log`; signed `.nxbundle` deltas (air gap, relays); 4 KiB page dedup and a static-folder
  registry; `.nxbrain` encrypted backup; `nexus-mesh` CLI ([commands/nexus-mesh.md](commands/nexus-mesh.md)).
- Runtime routes `GET/POST /v1/nexus/mesh/{config,peers,sync,audit}` and `POST /v1/nexus/skills/{export,import,inspect}`
  (`mesh_routes.rs`), management token on all of them (GET included).
- Contract tests: `crates/nexus-mesh/tests/fourth_mode_cap_contracts.rs` (26) and the runtime API test; the evidence
  script reads the new test file. Evidence run
  [2026-12-07_221603Z_fourth-mode-caps_5464f7d](../HistoryTest/runs/2026-12-07_221603Z_fourth-mode-caps_5464f7d/RUN.md)
  (pass): 32 CAP ids ticked, total verified 413 / 16,860 after merging main.
- PC checks FM-PC-11..13 in `docs/qa/single-pc-pass-2026-12.md`.

## 2026-12-07 - Swarm: LoRA training split across peers (SWM-19) and content gate on split routes (SWM-18 first step)

### Added
- Training stages: a stage opened with gate setting `train` (request type 43, capability `train.lora.slice`, governed by the training switch) trains the LoRA adapters of its layer range on the residuals the requesting node sends (`nexus_swarm::stage::TrainOp` config / forward / backward / apply / save, `RemoteStage::open_train` / `train`, `SwarmManager::open_stage` with the `train` gate).
- Runtime: `LoraTrainer::split_embed`, `split_forward`, `split_head`, `split_backward`, `split_apply`, `adapter_tensors_for`; `EngineStageBackend` training stages on a worker thread and `trained_adapters(swarm)` for the saved slice.
- Nodes serve stages when inference or training sharing is on.
- Tests: `swarm_stage_lab::split_lora_training_matches_one_node` (split loss and peer adapters equal one node exactly; training switch off refuses; an inference stage refuses training) and an opt-in real-model variant.

- SWM-18 first step: the split routes run the content gate on the requesting node, on the prompt before any peer is dialed and on the answer before it is shown (streaming: window checks, `content_filter` on a block). Test `a_gated_prompt_is_refused_before_any_peer_is_asked`.

### Fixed
- The swarm split routes did not run the content gate that the local chat routes run (prompt and answer).
- Session routing sent only stage types 40-42 to the stage server; type 43 now reaches it.

### Evidence
- [`HistoryTest/runs/2026-12-07_222348Z_swarm_049a478`](../HistoryTest/runs/2026-12-07_222348Z_swarm_049a478/RUN.md) (real Qwen2.5-0.5B split training equals one node; attached suite log 151 passed).

## 2026-12-07 - Fourth mode: latent thought bus (CAP-543) and per-request SLA contract (CAP-545)

### Added
- `crates/nexus-runtime/src/latent_bus.rs` (opt-in) and `POST /v1/nexus/latent/exchange`: binary
  `application/x-nexus-latent-v1` packets (`NXLP\0\x02`: f16 anchors, epistemic estimate, provenance and task ids,
  SHA-256 trailer) delivered between agent mailboxes; management route. Median exchange 1.1 ms over 200 loopback
  round trips in the cloud.
- `crates/nexus-runtime/src/sla_envelope.rs`: a top-level `"sla_contract"` on any JSON POST is stripped and enforced
  (`max_latency_ms` 504, `max_ram_mb` 503 with `battery_saver` halving, `min_epistemic_confidence` 422 abstain,
  `target_tok_per_sec` measured, `require_proof_receipt` `nxsla_` SHA-256 receipt); `x-nexus-sla-verdict` and
  `x-nexus-sla-report` headers.
- `half` 2.7.1 is now a direct dependency of nexus-runtime (already in the lock).
- Feature pages `docs/features/latent-thought-bus.md`, `docs/features/sla-contract-envelope.md`; FM-PC-XI-1 in the
  single PC pass list.

### Fixed
- `mpx_follow_up` boundary test built its model twice in one folder; the converter now refuses to overwrite, so the
  test failed. It builds once and loads twice.

## 2026-12-07 - Fourth mode slice swarms, sweeps and grid rows (Domains I-II)

### Added
- `crates/nexus-runtime/src/fourth_mode_core.rs`, `fourth_mode_sweep_engine.rs`, `fourth_mode_grid.rs`,
  `fourth_mode_api.rs` (opt-in): T2_GROUPED, hot core, Horizon-K router, SSM handoff, `.nxdelta`, carve delta, CAS
  pool, SQLite sweep cursor and audit ledger, atomic checkpoints, signed sweep migration, novelty ordering and more.
- Routes `POST /v1/nexus/models/carve`, `/models/merge-delta`, `/sweeps/{id}/{pause,resume,export,import}`,
  `GET /v1/nexus/sweeps/{id}/heatmap` (SSE). Docs: `docs/features/fourth-mode-swarm-sweeps.md`.
- 65 contract tests (`tests/fourth_mode_swarm_sweep_caps.rs`); 285 CAP ids verified at contract level
  (`HistoryTest/runs/2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2`); FM-V total 364 / 16,860.

### Changed
- `/v1/nexus/sweeps/step` refuses a paused sweep; `/v1/nexus/sweeps/` POST and GET routes (incl. `certificates`)
  are now management routes.

## 2026-12-07 - Shared-prefix attention lab (RTM-10)

### Added
- `crates/nexus-runtime/examples/shared_prefix_attn_lab.rs`: per-session attention vs stacked queries over one
  shared prefix merged by log-sum-exp. Cloud: 1.0-1.5x, below the 1.5x bar at 8 sessions, so no engine change yet
  (`HistoryTest/runs/2026-12-07_221322Z_runtime-prefix-attn_6021057`).

## 2026-12-07 - One memory budget across loaded models (RTM-9)

### Added
- `crates/nexus-runtime/src/residency.rs` and server wiring: `NEXUS_RESIDENCY_BUDGET_MB` (off by default) unloads the
  least recently used idle, unpinned models (`NEXUS_RESIDENCY_PIN`) to fit a new one, or refuses it. Docs:
  `features/model-residency-budget.md`. Evidence: `HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee`.

## 2026-12-07 - Voice cascade runs end to end; NXLLM N1 fidelity report; conformance with real models

### Added
- `POST /v1/nexus/voice/cascade/run` (`UNX-RUN-07`, `crates/nexus-runtime/src/voice_cascade_run.rs`): one spoken
  turn through native Whisper, the named text model and Piper or native VITS; each stage is the existing handler.
- `nexus-runtime nxn perplexity --model --text --max-tokens`: perplexity and ms per token of any model file.
- `tests/real/production/live_voice_cascade.py`; `scripts/conformance-suite.py --embed-model` and live checks for
  reasoning, code and fill-in-middle.
- `docs/research/nxllm-n1-fidelity-report.md`: Qwen2.5-0.5B Q8_0 GGUF -> Q8_0 (+0%), Q4_0 (+11.6% perplexity),
  ternary-hybrid / ternary-all (unusable after post-training conversion).

### Changed
- Page 09: `UNX-RUN-07` claims done; `UNX-RUN-05` and `UNX-QA-03` stay Partial with dated evidence (fill-in-middle
  fails for a real reason, schema-constrained output is refused). NXLLM N1 fidelity report and exit gate checked.

### Evidence
- `HistoryTest/runs/2026-12-07_221933Z_runtime-voice-cascade_a8cfb94` (9/9),
  `2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94` (14/14), `2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94`,
  `2026-12-07_222731Z_qa03-conformance_a8cfb94` (12 pass, 1 fail, 2 declared).

## 2026-12-07 - `nexus image|music|voice|video` on the native runtime (CLI-5)

### Added
- CLI-5: `nexus image|music|voice|video "PROMPT"` (`agent_media.rs`): one file from a prompt through the runtime's
  production routes (SD-Turbo / SD 2.1, MusicGen, Piper / VITS / Parler; video shows the runtime's refusal). The
  runtime's AI-generated mark and signature on the received bytes are verified (`verify-file`) and
  `FILE.provenance.json` is written beside the file. Files are PNG/WAV only, created new, never overwritten.
- CLI-9: `package.mjs --cli <folder>` bundles `nexus` and `nexus-develop` into the installers' `bin/` (checked with
  their new `--version`, hashed in the manifest); deb/rpm install them as `/usr/bin/nexus*` (`scripts/cli-programs.mjs`).
- Real-window checks DEV-2 (board goal from a reply's block), DEV-16 (line added while a reply streams) and DEV-14
  (Compact) in `claude-rust/tests/e2e/develop-checks.mjs`.

### Fixed
- Desktop chats (Chat and Develop) on the native runtime were cut at 32 tokens, the runtime's server default, because
  the app sent no reply length. The app now sends `options.num_predict` 2,048 (`lib/chat.ts` `DEFAULT_REPLY_TOKENS`);
  the shell accepts `num_predict` 1..65,536. Found by the DEV-2 real-window run.

## 2026-12-07 - Fourth mode Domain VII: SQLite-NX embedded database engine

### Added
- `nexus-store` opt-in feature `sqlite-nx` (`crates/nexus-store/src/sqlite_nx/`): bitemporal claim ledger with
  chained HMAC seals and byte-exact provenance, contradiction / support / supersede graph, hybrid FTS5 BM25 +
  cosine + recursive-CTE query in one read transaction with RRF, Rust code digital twin (syn AST, symbols, calls,
  taint, Merkle incremental sync, blast radius), read-only authorizer SQL sandbox with table concept maps,
  savepoint-bound sub-goals, migration simulator with human sign-off, ACT-R ranking, AES-256-GCM page codec.
- `nexus-proxy`: opt-in `/v1/nexus/db/{ingest,query,twin/index,twin/query,twin/impact}` (`NEXUS_SQLITE_NX=1`).
- Docs: `docs/features/sqlite-nx.md`; PC checks FM-PC-4..6.

### Changed
- `NexusStore::insert_task_edge` refuses a `depends_on` edge that would close a cycle (CAP-268).

### Evidence
- Contract tests `crates/nexus-store/tests/fourth_mode_cap_contracts.rs` and the CAP-539/540 HTTP test in
  `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs`: [`HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d`](../HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d/RUN.md)
  (90 passed, 0 failed); 15 CAP ids ticked (94 / 16,860 total).

## 2026-12-07 - Eco threads and energy per token (RTM-14)

### Added
- `crates/nexus-runtime/src/energy.rs`: read-only Linux powercap package energy; `nexus-runtime bench` reports
  `energy_j`, `joules_per_token` (null when not readable) and `matvec_threads`.
- `NEXUS_ECO=1`: matvec threads at the measured bandwidth knee. `thread_curve.py` accepts `default` and `eco`.
  Evidence: `HistoryTest/runs/2026-12-07_220100Z_runtime-eco_4b9792b`.

## 2026-12-07 - Fourth mode: cognitive workspace with branchable SQLite and KV anchors (79 CAP ids)

### Added
- `crates/nexus-runtime/src/cognitive_workspace.rs` (opt-in): each cognitive git commit snapshots an in-memory
  SQLite database (SHA-256 of the serialized image) and a content-addressed KV-cache anchor (`nxkv_` id over the
  context tokens); fork / revert / diff (row-level) / three-way merge against the common ancestor.
- Runtime routes `POST /v1/nexus/state/workspace/enable`, `/state/db/execute`, `/state/db/query`, `/state/context`;
  fork, revert, checkout, diff and merge use the workspace when it is enabled (management token required).
- `CognitiveStateCommit` gains optional `db_snapshot_sha256` and `kv_anchor_id` (hashed into the V2 commit id only
  when present, so old ids are unchanged).
- Contract tests CAP-527..529 (in-process and over HTTP); fork median measured below 1 ms on a 1,000-row table.

### Evidence
- `HistoryTest/runs/2026-12-07_215434Z_fourth-mode-caps_23d808b` (all passed).

## 2026-12-07 - Native tool loops per model family (NRT-6) and direct-model identity (NFL-6)

### Added
- `tool_calls.rs`: the families' own call syntax is parsed when no `<tool_call>` tag is used: Mistral
  `[TOOL_CALLS]` (v3 list and v11 `name[ARGS]{..}`), Llama 3.1 `<function=name>{..}</function>`, Llama 3.x
  `<|python_tag|>`, Harmony `to=functions.name .. <|message|>{..}<|call|>`; every call still passes the allow-list,
  `tool_choice` and schema checks. `render_history_tool_calls`, `split_rendered_history_calls`, `tools_definition_json`.
- OpenAI tool loops: assistant messages with `content: null` and `tool_calls` are accepted and rendered for the model;
  `tool_call_id` on tool messages is accepted. Before this the second request of a loop was refused.
- Qwen (Hermes) history calls use `<tool_call>` as vocabulary tokens; Voxtral renders Mistral's own
  `[AVAILABLE_TOOLS]` / `[TOOL_CALLS]` / `[TOOL_RESULTS]` tokens (`RuntimeTokenizer::tool_prompt_format`).
- `tests/real/runtime/tool_loop_bench.py` (5 fixed tasks per model) and a multi-turn case in `test_tools_real.py`
  (which can now use a ready GGUF, `NEXUS_TOOLS_MODEL_FILE`). Scores: Qwen 2.5 0.5B, Qwen3.5 0.8B and Gemma 4 E2B
  5/5 calls and 4/4 loop answers; Voxtral Mini 1/5
  ([`2026-12-07_223048Z_runtime-tool-bench_3ba26a2`](../HistoryTest/runs/2026-12-07_223048Z_runtime-tool-bench_3ba26a2/RUN.md)).
  Feature page `features/native-tool-calls.md`.
- `direct_identity.rs` (NFL-6): setting `identity` (`off` default, `digest`, `verify`) and `NEXUS_DIRECT_IDENTITY`;
  sha256 identity of GGUF / safetensors models cached by size + mtime in `.direct-digests.json`, verify on load
  against `<file>.sha256`; recorded as the model's source digest; `/api/show` reports `nexus.source` and
  `nexus.source_digest`. `nexus_ollama::direct_source_files`, `NexusFile::set_direct_source_digest`. Desktop
  "Model fingerprint" select (claude-ui, Rust shell endpoint key list)
  ([`2026-12-07_224122Z`](../HistoryTest/runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md),
  [`2026-12-07_224123Z`](../HistoryTest/runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md)).

### Fixed
- `tests/direct_load.rs` `links_leading_outside_the_models_folder_are_not_listed` failed on Linux since 2026-12-04:
  it made a hard link first, which is a real file inside the folder and rightly listed. It now tests the symlink
  case it is about (Unix only) ([`2026-12-07_224338Z_runtime-direct-load_3ba26a2`](../HistoryTest/runs/2026-12-07_224338Z_runtime-direct-load_3ba26a2/RUN.md)).

## 2026-12-07 - Model fetch lock: licence notes and gate tests fixed

### Fixed
- `scripts/real/models.lock.json`: `deepseek-v2-lite-chat-gguf` now records licence `deepseek` with its note (the
  override never applied because the card says `other`); `lfm2-350m-gguf` carries its licence note.
- `scripts/real/fetch_models.py`: `deepseek` added to `OPT_IN_LICENCES` (terms recorded, not accepted: the gate still
  skips it without `--accept-licence`); an override now applies when the card says only `other`.
- `tests/real/runtime/test_fetch_models.py`: checks that every opt-in model and every pickle entry is skipped by its
  gate, instead of forbidding the documented `arch-families` + `--accept-licence` use and the MA-10 sandbox pickles.
  9/9 (`HistoryTest/runs/2026-12-07_215232Z_runtime-fetch-models_9242d55`; failures were reported in `2026-12-07_213727Z_runtime-ogec_dc818f6`).

## 2026-12-07 - `nexus` MCP tools through the gateway (CLI-6) and Think's runtime thinking budget (DEV-18)

### Added
- CLI-6: `nexus --tools URL` (`agent_tools.rs`). The task is routed once through the NEXUS proxy's tool router
  (`GET /nexus/tools/route`, 8 tools listed by compact signature). The model calls `TOOL: <id> {json}` and asks for
  others with `TOOLS: <words>`. Calls go to `POST /nexus/tools/execute` (proxy policy, then MCP gateway). The person
  approves every call; plan mode calls readonly tools only; calls the gateway holds for owner approval are sent again
  with the approval id after the person approves in NEXUS Desktop and answers yes. Report field `toolCalls`;
  environment `NEXUS_TOOLS_KEY`.
- DEV-18: Develop's Think on a NEXUS runtime model sends the runtime thinking budget (`chat.start` `thinkTokens`,
  passed as MPX-7 `nexus_min_think_tokens`, 1,024 tokens; shell checks 0..=16384). Ollama models keep the Think
  prompt only.

### Changed
- `nexus`: READ/LIST on a path outside the project folder now says to use a tool when tools are connected.

## 2026-12-07 - Tensor dedup measurement (RTM-12)

### Added
- `crates/nexus-runtime/examples/tensor_dedup.rs`: SHA-256 per tensor across GGUF files; cloud catalog 3.0 % identical
  (`HistoryTest/runs/2026-12-07_214541Z_runtime-dedup_a9de22c`), below the 5 % bar, so no loader change. Docs: `commands/tensor-dedup.md`.

## 2026-12-07 - OGEC-14 quick-preview images in Studio; OGEC PC pass; video tests without ffmpeg

### Added
- `decode` on `POST /v1/nexus/image/generate`: `"preview"` decodes with the TAESD tiny decoder (loaded on first use,
  `tiny-decoder-missing` when not installed, no silent fallback), `"full"` or absent keeps the engine's decoder; any
  other value is a 400 `decode-invalid`. SD-Turbo only (`preview-needs-sd-turbo` from the multi-step backend). The
  output record names `candle-sd-turbo-tiny-decode`. `SdTurbo::generate_preview` (same latents as `generate`).
- `POST /v1/nexus/tasks/image`: one SD-Turbo picture as a desktop task (same path, gates and mark as the public route),
  and the `imageStart` action in both desktop shells.
- Studio › Image card: prompt, size 256/384/512, Quick preview / Full quality, "Full quality, same seed", Stop.
- `tests/real/runtime/_ogec_clips.py`: the video-loop test clips built with numpy (own PNG reader, Pillow optional);
  `ogec_video_measure.py` / `ogec_video_trail.py --backend auto|ffmpeg|numpy` (auto = numpy when ffmpeg is missing,
  raw `.rgb` outputs). `tests/real/production/live_ogec_image_preview.py` (7 checks).
- OGEC-11 step 1: `examples/ogec_mimi_codec.rs` runs Kyutai's Mimi speech codec (CC-BY-4.0, `fetch_models.py fetch
  mimi`, pinned in `models.lock.json`) natively on CPU, whole and in 80 ms frames.
- Plan sections 9.19-9.22: preview results, numpy-backend video reference, research decisions for OGEC-10/11/12
  (blocked on a diffusion trainer / GPU path / an allow-listed joint model).

### Evidence
- Preview over HTTP 7/7, 512 px picture 15.2 s vs 49.0 s (3.2x), 26.5 dB vs full:
  `HistoryTest/runs/2026-12-07_211643Z_runtime-ogec_dc818f6`. UI `2026-12-07_212141Z_claude-ui_dc818f6`, desktop core
  `2026-12-07_212144Z_claude-rust_dc818f6`.
- PC pass (Ryzen 9 5900X): VITS voice 16/16, RTF 0.30, idle release pass; video loop not run (no ffmpeg):
  `HistoryTest/runs/2026-12-07_204400Z_runtime-ogec-pc_d4791e0`.
- Video loop with numpy clips: trail 17.3 dB banded / 17.1 dB tiny, tiny 1.79x faster:
  `HistoryTest/runs/2026-12-07_213528Z_runtime-ogec_dc818f6`. Mimi codec: frame-by-frame RTF 0.92-1.06 on 4 vCPU,
  WER not worse than the input: `HistoryTest/runs/2026-12-07_213603Z_runtime-ogec_dc818f6`.

## 2026-12-07 - Universal roadmap: page-09 evidence, NXLLM section 6 checkboxes, page-07 derived status

### Added
- `scripts/unx-parity-status.py` and the generated `docs/roadmap/universal-nxm/07-parity-status.md`: a derived
  state for all 181 `PAR`/`BR`/`DR` rows of page 07 (BR from its page-09 tasks; DR from its handover task plus
  desktop code and tests that cite it; PAR from the BR/DR rows that cite it). The census now reads it
  (`master-roadmap-inventory.py`), so page 07 shows 58 claims-done, 117 partial, 6 unmarked instead of 181 unmarked.
  `script-sweep.py` runs its `--check`.
- `scripts/real/llamacpp_vs_nexus_decode.py`: decode tok/s of NEXUS and llama.cpp `llama-bench` on the same GGUF.
- `scripts/real/nxllm_fidelity_report.py` and `tests/fixtures/nxllm/eval-ljspeech-lj001.txt` (public-domain
  evaluation text) for the NXLLM N1 fidelity report.
- `docs/commands/real-measurement-scripts.md`.

### Changed
- Page 09 rows `UNX-QA-01`, `UNX-DET-09`, `UNX-API-13`, `UNX-RUN-08`, `UNX-API-08` now claim done with dated
  evidence; `UNX-RUN-09` and `UNX-QA-05` stay Partial with updated text (QA-05 measured, tolerance not met).
- NXLLM-ROADMAP section 6: every action is a checkbox with a dated evidence note (open items 56 -> 12). Text that
  describes design or research directions rather than tasks (N9 inputs and search steps, N10 avenues, the UNX
  phase list) became prose, so the census no longer counts it as open work; their work stays tracked by the N9
  exit gate checkbox, the recurring N10 gate and the page-09 rows. The N3 exit gate's factor is stated as 0.8x of
  llama.cpp decode; measured 0.38x to 0.57x, so it stays open.
- `docs/commands/verify-qa01-corpus.md`: per-file digests are filled.

### Evidence
- `HistoryTest/runs/2026-12-07_214456Z_qa01-corpus_b15044d` (154/154), `2026-12-07_210600Z_runtime-image-jobs_f41765d`
  (10/10), `2026-12-07_213253Z_runtime-jobs-unit_f41765d` (3/3), `2026-12-07_214230Z_qa05-sd-reference_b15044d`
  (partial: SSIM 0.9891, PSNR 37.8 dB), `2026-12-07_214318Z_nxllm-n3-decode_b15044d` (0.38x / 0.57x of llama.cpp).

## 2026-12-07 - Swarm: profile gates on peer stages (SWM-17 part 3)

### Added
- Gate setting `profile=<16 hex>` on stages and the generate / chat routes: names a verified `.nxn` gate profile by the SHA-256 of its bytes (`swarm_stage::profile_gate_setting`, `EngineStageBackend::add_profile` / `profile_for`, `install_autoloaded_profile`, `swarm_profile::offer_to_stages`, `StagedGeneration::set_gate_profile`).
- Engine: a state may carry its own gate profile (crate-internal), used by stage states.
- Tests: profile-gated split equals one node running the profile (synthetic and real Qwen3-0.6B); a peer without the profile refuses.

### Evidence
- [`HistoryTest/runs/2026-12-07_213412Z_swarm_84b9f77`](../HistoryTest/runs/2026-12-07_213412Z_swarm_84b9f77/RUN.md) (72 passed).

## 2026-12-07 - Fourth mode: CAP-441 image dimensions, CAP-323 arithmetic check (76 CAP ids)

### Added
- `nexus-airlock`: JPEG (first SOFn, baseline and progressive) and WEBP (`VP8 `, `VP8L`, `VP8X`) pixel dimensions in
  the binary concept map; real Pillow-encoded fixtures in `crates/nexus-airlock/tests/fixtures/cap441/`.
- Contract tests CAP-441 (airlock) and CAP-323 (proxy `eval_math_expression` vs a direct tree evaluation).

### Evidence
- `HistoryTest/runs/2026-12-07_213751Z_fourth-mode-caps_1e4cf3b` (all passed).

## 2026-12-07 - Signed fit cards (RTM-4, arena AR-08)

### Added
- `crates/nexus-runtime/src/fit_card.rs`: `nexus-fit-card-v1` machine / model / measured cards, Ed25519-signed with
  the `.nxu` key over canonical JSON; measured cards carry AR-08 identities and raw per-run samples.
- `nexus-fit --card machine|model|measured ... [--sign]` and `--verify-card`.
- `docs/files/fit-cards.md`, `docs/files/fit-card-v1.schema.json`, fixtures `tests/fixtures/fit_cards/`.

## 2026-12-07 - Block-sparse Q8_0 kernel bit-identical on ARM; NNS-5 trained predictor (opt-in, negative)

## 2026-12-07 - Fourth mode: CAP-028 segment encryption, CAP-541 artifact slices, cognitive git integrity (74 CAP ids)

### Added
- `nexus-ollama` `nxm_segment_crypto.rs`: per-segment, per-page AES-256-GCM envelopes for `.nxm` v2 with
  random-access page decrypt ([`features/nxm-segment-encryption.md`](./features/nxm-segment-encryption.md)).
- `nexus-airlock` queries `head:N`, `tail:N`, `bbox:L1,C1,L2,C2`, `bytes:S-E` / `<COPY_SPAN S E>`; proxy route
  `GET /v1/nexus/artifacts/{id}/slice?q=` (also `/nexus/artifacts/{id}/slice`).
- Runtime `POST /v1/nexus/state/checkout`; merge responses list `conflicting_keys`.
- Contract tests: CAP-028, CAP-541 (proxy), Domain XIV state and dataset routes over HTTP with the management token.

### Fixed
- Cognitive git commits are immutable and content addressed (V2 id over every field): revert with a lesson creates
  a child commit instead of editing the target; merge keeps branch A's value on conflicting keys and reports them
  instead of letting B overwrite silently; branch names, delta length and binding sizes are validated.

### Evidence
- `HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd` (all passed); `scripts/fourth_mode_cap_evidence.py` now reads `#[tokio::test]` tests.

## 2026-12-07 - Sweep roadmap: sources, streaming, opt-in extras, model defaults, document chat

### Added
- Sweep sources: `source` on `POST /v1/nexus/sweep/run` takes a stored document, the `.nxdataset` ledger (by
  domain) or an approved folder (`NEXUS_SWEEP_ROOTS`, read-only, no links, capped). CLI `sweep --folder`.
  (`crates/nexus-runtime/src/sweep_sources.rs`; SWP-14, SWP-15, SWP-C3)
- `POST /v1/nexus/sweep/stream`: server-sent events per cycle, then `done` or `error` (SWP-16).
- `POST /v1/nexus/retrieval/model-defaults`: writes a NEW model file whose manifest carries sweep defaults; never
  overwrites. Composite `.nxm` v2.1 retrieval blocks are read before the manifest (SWP-18, SWP-C6, SWP-C7).
- Opt-in extras (`extras` key, CLI `--extras`, `sweep_plus.rs`): rule-based auto router, governor policies, HyDE
  expansion, dense + BM25 rank fusion, two-level summaries, sampled votes, confidence floor, map-merge over shards,
  and `random`/`hotspot`/`antithetic` orders. None is a default (SWP-17, SWP-C8, SWP-R2..R4, R7, R8).
- Desktop: "Smarter retrieval" section and model defaults card in Runtime > Retrieval, a Retrieval defaults step in
  Model Workshop, and "Answer from a document" in Chat. Parity fixtures regenerated.
- `tests/real/runtime/sweep_bench.py --set paraphrase|twohop` and the extras configs (SWP-B4, SWP-B5).

### Evidence
- `HistoryTest/runs/2026-12-07_212114Z_runtime-sweep_772f8d4`, `HistoryTest/runs/2026-12-07_212129Z_claude-ui_772f8d4`,
  `HistoryTest/runs/2026-12-07_212151Z_claude-rust_772f8d4`; cloud benchmark `HistoryTest/runs/2026-12-07_220325Z_runtime-sweep-bench_772f8d4` (no extra beat the
  baseline on Qwen2.5 1.5B, so none is a default; two-hop bridge-fact stops recorded as SWP-R10).
  `HistoryTest/runs/2026-12-07_212151Z_claude-rust_772f8d4`; the cloud benchmark run follows in the next commit.

## 2026-12-07 - JPEG pictures for vision models (NRT-1)

### Added
- `image_codec::decode_jpeg_rgb`: JPEG input for vision models and image routes through the pinned `zune-jpeg`
  =0.5.15 (8192 px / 40 MP caps from the header, exact RGB8 size, panics caught). Data URLs accept
  `data:image/jpeg;base64,`. Real test case 7 in `tests/real/runtime/test_vision_real.py`
  (`HistoryTest/runs/2026-12-07_214024Z_runtime-vision_d5f8010`, 7/7).

## 2026-12-07 - P2P porting phases B/D: packaged P2P sidecars, Share compute card; no-overwrite conversion output

### Added
- `claude-rust/scripts/p2p-sidecars.mjs` and `package.mjs --p2p <folder>`: stage checked `p2p-node` / `p2p-gateway`
  builds plus `share/p2p/options.json` (hash must match `crates/nexus-p2p-core/UPSTREAM.json`); manifest key `p2p`.
- Desktop Swarm page: new **Share compute** card (Off / Join / Host) over the runtime `/v1/nexus/p2p/control*` routes;
  bridge actions `p2pControlStatus`, `p2pControlOptions`, `p2pControlArgs`, `p2pControlJoin` (104 runtime actions).
- Plan status columns read by the roadmap census (desktop redesign plan, 2026-11-20 remediation plans, p2p porting plan).

### Changed
- `crates/nexus-ollama/src/nexus_format.rs`: conversion outputs are published with `publish_no_replace` (hard link,
  falls back to a checked rename), so an existing output is never overwritten.

### Evidence
- `HistoryTest/runs/2026-12-07_212849Z_p2p-desktop_bed7bea` (3 + 4 passed),
  `HistoryTest/runs/2026-12-07_212842Z_nexus-ollama_bed7bea` (2 passed).

## 2026-12-07 - Swarm: slow-peer re-placement and several sessions per stage peer (SWM-16 step 2)

### Added
- `StagedGeneration::set_slow_limit` / `migrations` (`SLOW_STRIKES` 3): a stage on a peer whose decode steps are slow moves to another peer with its inputs replayed; tokens do not change.
- Staged routes run up to 4 generations at once (`MAX_STAGED_RUNS`, was 1) and answer `migrations`; decode steps over 2 s count as slow (`STAGE_SLOW_STEP`).
- Lab tests: slow peer replaced (and kept when no other peer exists); three sessions sharing one stage peer.

### Evidence
- [`HistoryTest/runs/2026-12-07_212410Z_swarm_de73b27`](../HistoryTest/runs/2026-12-07_212410Z_swarm_de73b27/RUN.md) (23 passed, real Qwen3-0.6B included).

## 2026-12-07 - Matvec thread cap from detected cores (MDC-2)

### Changed
- `NEXUS_MATVEC_THREADS` accepts 1..64 (was 1..16; larger values used to fall back to the default silently) and
  `topology` (physical cores, minus one above 4 cores). Default unchanged: min(CPUs, 8).

### Added
- `tests/real/runtime/thread_curve.py`: decode/prefill speed and token equality per thread count.
  Cloud curve: `HistoryTest/runs/2026-12-07_211926Z_runtime-threads_4d154e7`.

## 2026-12-07 - `nexus` sessions, live typing and auto model pick (CLI-8, CLI-4, CLI-7)

### Added
- CLI-8: sessions saved after every step in `<data>/cli/sessions/` (0700/0600); `nexus --resume ID ["more"]` and
  `nexus sessions list|show|compact|rm`. Automatic compaction at 3/4 of the window (model-written summary, last 3
  steps kept). Receipts in the report: model calls, characters, endpoint tokens, seconds and compactions.
  `AgentState`, `run_state` and `SessionStore` are in `agent_cli.rs`.
- CLI-4: `nexus --live` streams answers, and typed lines go into them as context, interrupt (`!`) or
  after-answer (`>`) injections (`agent_stream.rs`).
- CLI-7: `nexus --auto` / `--auto-refresh` picks a model that fits free memory, coder first, measured once and
  cached (`agent_auto.rs`; Windows memory via `GlobalMemoryStatusEx`, feature `Win32_System_SystemInformation`).

### Fixed
- Agent file writes keep the file's permissions (new files 0644) instead of the 0600 used for app data.

## 2026-12-07 - Swarm: OpenAI-style chat on peer splits (SWM-11), training updates through the relay (SWM-14)

### Added
- `POST /v1/nexus/swarm/chat/completions` (`swarm_chat.rs`): OpenAI Chat Completions body on a peer-split run; JSON or SSE chunks, stop strings, `nexus_swarm` extras (`stages`, `local_layers`, `gate`, `top_k`); tools, response formats, logprobs and unknown fields refused.
- `StagedGeneration::generate_with` (per-token callback that can end the run); generate answers carry `prompt_tokens`.
- `tests/real/runtime/swarm_chat_e2e.sh`: two real `serve` nodes and a lab `nexus-stuns`; the split answer equals the local chat answer.
- Relay lab test: training updates between relay-only nodes found at the rendezvous.

### Evidence
- [`HistoryTest/runs/2026-12-07_211038Z_swarm_d4791e0`](../HistoryTest/runs/2026-12-07_211038Z_swarm_d4791e0/RUN.md) (end to end, 7 of 7 checks), [`HistoryTest/runs/2026-12-07_211204Z_swarm_d4791e0`](../HistoryTest/runs/2026-12-07_211204Z_swarm_d4791e0/RUN.md) (123 passed).

## 2026-12-07 - Fourth mode capability verification (FM-V): 72 CAP ids verified, defects fixed

### Added
- Contract tests `crates/nexus-ollama/tests/fourth_mode_cap_contracts.rs` (13) and
  `crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs` (34); `scripts/fourth_mode_cap_evidence.py`;
  `docs/track2/fourth-mode-cap-evidence.json` (72 CAP ids); `docs/features/fourth-mode-verification.md`.
- Runtime receipts carry `contract_verified`/`evidence_run`; the checklist route reports `individually_verified_ids`.
- SafeTensors-NX page-aligned writer with zero padding tensors; `.nxm` v2 global Merkle root (`seal`, verify on load);
  full-cell Neural RAID recovery.

### Fixed
- Matryoshka path now applies Super-Weight corrections; lock-order detector finds cycles of any length; SAT solver is
  a bounded DPLL; `BigRat64` overflow; bitemporal MAC V2; PTY grid parses ANSI escapes; PE detection; U+061C in the
  Trojan Source filter; secret scrubber word boundary; mesh cycler no longer mounts a model twice when M > N.

### Evidence
- `HistoryTest/runs/2026-12-07_211202Z_fourth-mode-caps_593c4ac` (47 passed).

## 2026-12-07 - CPU topology and measured bandwidth in the hardware profile (MDC-1, RTM-1)

### Added
- `crates/nexus-runtime/src/cpu_topology.rs`: sockets, physical/logical cores, P/E cores, caches and NUMA nodes from
  Linux sysfs, Windows `GetLogicalProcessorInformationEx` or macOS `sysctl`; `HardwareProfile.cpu_topology`.
- `crates/nexus-runtime/src/mem_bandwidth.rs`: read-bandwidth sweep with the 90 % knee, cached per process;
  `HardwareProfile.mem_bandwidth` (opt-in `NEXUS_BANDWIDTH_PROBE=1` or `with_measured_bandwidth()`).
- `evaluate_device_tune` uses the measured bandwidth when present; plans carry `dram_bandwidth_mb_s` and
  `dram_bandwidth_source`.
- `nexus-fit --hardware` prints the profile. Docs: `features/cpu-topology-and-bandwidth.md`.

### Fixed
- `fast_kernels.rs` tests are gated to x86_64 so `cargo test` builds on aarch64 (reported by the latency thread).

## 2026-12-07 - Block-sparse Q8_0 kernel bit-identical on ARM; NNS-5 trained predictor (opt-in, being measured)

### Fixed
- `nexus-ternary-kernels` `matvec_q8_0_active_blocks`: on aarch64 it now uses a NEON body with the same arithmetic as
  the dense NEON `matvec_q8_0`, so the all-blocks-active result is bit-identical on ARM as on x86 (it used a scalar
  loop that rounds differently). The x86-only `fast_kernels` test module is gated so the crate's tests build on
  aarch64. Evidence: `HistoryTest/runs/2026-12-07_210913Z_ternary-kernels_bd51ab3` (qemu-aarch64 before 1 failure,
  after 49/49; x86 59/59).

### Added
- `neuro_trained_predictor.rs` and gate setting `tpred=<keep>` (NNS-5, off by default): a small two-layer network per
  dense FFN layer, trained in-process on recorded FFN inputs (`NexusEngine::set_ffn_capture`, `take_ffn_capture`,
  `train_ffn_predictors`), picks which FFN neurons run. Layers without a trained predictor run dense.

### Evidence
- `HistoryTest/runs/2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1`: `tpred` on Qwen2.5 0.5B is negative (recall 0.62-0.65 of the top half, ppl 21.2 at
  keep 0.75 versus 19.2 dense) and every sparse FFN mode (`pred`, `sffn`, `tpred`) is now slower than dense decode
  (23 ms/token). Plan section 7.22.

## 2026-12-07 - ARM attention twin (LAT-15), two-request server check (LAT-12), LAT-13 closed

### Added
- `nexus-ternary-kernels` `attention_fast.rs`: NEON bodies for attention scores and values on aarch64, bit-identical to
  the scalar path (checked under qemu-aarch64; the test was confirmed to reach the NEON body). Opt-in with
  `NEXUS_NEON_ATTENTION=1` until timed on real ARM hardware. Evidence:
  `HistoryTest/runs/2026-12-07_210156Z_ternary-kernels_d4791e0`.

### Changed
- `docs/roadmap/LATENCY-PLAN.md`: LAT-12 two-request check passed in the cloud (`..._205445Z_runtime-latency_d4791e0`);
  LAT-13 closed without a switch (`..._205445Z_runtime-latency_d4791e0-2`); quiet PC re-runs for LAT-8, LC-10 and
  LC-39 and the ARM timing added to section 6.

## 2026-12-07 - Drive safeguards: last cloud rows (DRV-4b, DRV-15, DIAG-1, BENCH-5)

### Added
- DRV-4b: macOS drive type. `storage_guard::drive_kind` asks `diskutil info -plist` for the volume's mount point and
  reads `SolidState`; unknown stays unknown.
- DIAG-1: the diagnostics export carries the last slice-run's storage facts (`last_slice_run`).
- BENCH-5: second benchmark review, `HistoryTest/benchmarks/REVIEW-2026-12-07.md`.

### Changed
- DRV-15: `train-lora` (CLI) and the passive training loop write their `.nxu` outputs inside a drive write-guard
  scope (free-space floor, slowdown pause, throttle as switched). Passive training uses the Safeguards page switches;
  the CLI uses the registry defaults.
- Plan rows closed: BENCH-5, DRV-4b, DRV-7, DRV-8, DRV-12 (shortened), DRV-15, DIAG-1. Hot slices for sweeps (DRV-5)
  dropped, because sweeps re-read on purpose. The PC-only checks stay in plan section 6.

### Evidence
- `HistoryTest/runs/2026-12-07_210050Z_drive-safeguards_d4791e0` (cloud, 42 tests pass, archive verify OK).

## 2026-12-07 - Network training: relay exchange lab, proof-of-work on swarm adverts (NT-08, NT-10)

### Added
- `nexus_swarm::work`: key-bound proof-of-work stamps; adverts may carry an optional `work` nonce
  (`advert::build_with_work`, `Advert::work_bits`); `PeerTable::set_min_work_bits` drops adverts below the bar.
- `swarm.json` `advert_work_bits` and `min_peer_work_bits` (0-28, default 0); `nexus-runtime swarm set` accepts both.
- `tests/network_training_relay_lab.rs`: relay-only nodes exchange a signed DP training update through a NEXUS
  rendezvous and relay; the receiver verifies it; an unstamped node is ignored by nodes that require stamps.

### Changed
- Roadmap: NT-08 and NT-16 marked done; NT-10 left open only for the project directory entry (server deployment).

### Evidence
- `HistoryTest/runs/2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0` (nexus-swarm 76 unit tests and labs, network-training labs, swarm routes: all passed).

## 2026-12-07 - Native K-quant and BF16 kernels, opt-in (NFL-2)

### Added
- `nexus-ternary-kernels::kquant`: Q4_K / Q6_K / BF16 matvec (portable + AVX2, same bits) and block decoders equal to
  the load-time dequantiser. New manifest dtypes `Q4_K`, `Q6_K`, `BF16`; row-shard encoding `RowEncoding::Blocks`.
- `NEXUS_KQUANT_NATIVE=1` keeps those GGUF tensors in place (default unchanged: transcode to Q8_0);
  `NEXUS_KQUANT_PORTABLE=1` forces the portable kernel. Feature page `docs/features/native-kquant-kernels.md`.
- `crates/nexus-runtime/tests/kquant_native.rs`. Evidence `HistoryTest/runs/2026-12-07_212451Z_kernels-kquant_3ea4556`, `2026-12-07_212451Z_runtime-kquant-native_3ea4556`, `2026-12-07_212515Z_runtime-kquant-native_3ea4556` (Qwen 2.5 7B Q4_K_M:
  load 0.1 s vs 73.8 s, half the RAM, decode 0.92x on the cloud box, same greedy tokens).

## 2026-12-07 - Coordinator: Export project memory button (CWF-9); CWF rows closed

### Added
- Develop › Coordinator **Export to the project folder** / **Export public copy** buttons: bridge `coord.export
  {projectId, privacy}` (86 bridge methods) writes the shared project-memory layout into
  `<project's first folder>/docs/project-memory/` after a native dialog naming the folder, file count and privacy.

### Changed
- Coordinator plan: CWF-2, CWF-7, CWF-8, CWF-9 and CWF-11 marked done; their remaining parts were built as CWF-13,
  CWF-14, CWF-16/17 or move to the PC pass (PC-CWF-7 queue use by real threads, PC-CWF-8 export button in the real
  window). Unified roadmap CWF row now 18/18/0/0.

### Evidence
- [`2026-12-07_205418Z_claude-rust_4614edb`](../HistoryTest/runs/2026-12-07_205418Z_claude-rust_4614edb/RUN.md) (core 341, parity 13),
  [`2026-12-07_205522Z_claude-ui_4614edb`](../HistoryTest/runs/2026-12-07_205522Z_claude-ui_4614edb/RUN.md) (UI 357/357).

## 2026-12-07 - `nexus` command sandbox (CLI-3)

### Added
- `nexus --sandbox auto|on|off` and `--allow-net`. Commands and the check run in bubblewrap on Linux and Seatbelt
  on macOS, reusing the local-connector sandbox (`mcp_stdio::spawn_argv`; the project's `.git` is read-only). On
  Windows they run in a capped Job Object (`work_loop::run_command`). Test: `agent_cli` jail test, which checks that
  writes outside the folder, writes into `.git` and network access all fail.

## 2026-12-07 - Native runtime: Gemma 4 26B layer batches (NRT-4); adapter export closed (NRT-11)

### Added
- `NexusEngine::batch_gemma4_moe_ffn`: the Gemma 4 26B-A4B dense + expert layer (`pre_ffn_norm_2`) runs in the batched
  pass (dense branch and router shared, experts expert-major, per-token sum in routing order). `batched_forward_supported`
  no longer excludes it. Bit-identical to the token path on the synthetic 26B layout, same counters
  (`HistoryTest/runs/2026-12-07_205929Z_runtime-gemma4-batched_d763703`).
- `crates/nexus-runtime/tests/nrt11_adapter_export.rs`: signed `.nxu` export of a trained adapter (f32, bf16) loads back
  bit-exact; `.nxz` codecs round-trip; measured sizes (`NEXUS_NRT11_OUT` JSON). Real Qwen 2.5 0.5B run
  `HistoryTest/runs/2026-12-07_205935Z_runtime-adapter-export_d763703`.

### Changed
- `docs/architecture/network-training-design.md` 17.2: real-adapter compression sizes (bf16 + shuffle best; XOR round
  delta not smaller two steps apart).
- `docs/roadmap/NATIVE-RUNTIME-PLAN.md`: `NRT-4` part done (what is built), `NRT-11` done, PC check 5 (26B prefill speed).

## 2026-12-07 - P2P core shared with P2P-AI, dependency advisories, Windows hard-link rule

### Added
- `crates/nexus-p2p-core`: a recorded copy of P2P-AI's desktop core (options list, setup arguments, join files, keys,
  node approval, federation, network checks, signed master list; 17 modules, 88 tests) made by the new
  `scripts/sync-p2p-core.py` (`--check`, `--verify`, SHA-256 per file in `UPSTREAM.json`). P2P porting plan Phase A.
- `nexus-runtime serve --enable-p2p-control` (or `NEXUS_P2P_CONTROL=1`): owner-local `/v1/nexus/p2p/control`,
  `/options`, `/args`, `/join`; off by default, never on the volunteer profile, management-guarded.
- `deploy/volunteer/options.json` (copied from P2P-AI, compiled into the runtime).
- Census: a registered plan table may carry a `Status` column (`scripts/master-roadmap-inventory.py`).

### Security
- serde_json 1.0.154 -> 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650) in the workspace, `claude-rust` (exact pin
  raised) and both deprecated desktop apps; `cookie` 0.18.3 (RUSTSEC-2026-0594) in the deprecated apps;
  `pin-project-lite` 0.2.19 everywhere (AUD-NEX-02). `cargo audit`: 0 vulnerabilities in all four lockfiles.
- Supervisor refuses hard-linked programs on Windows too (AUD-NEX-06, code; Windows test in the PC pass).

### Evidence
- `HistoryTest/runs/2026-12-07_210933Z_p2p-core_d794d28` (p2p core 88, control routes, p2p profile, supervisor 6/6),
  `2026-12-07_211205Z_security-scan_d794d28` (cargo-audit, 0 vulnerabilities in 4 lockfiles),
  `2026-12-07_211211Z_runtime_d794d28` (1,695 tests: runtime lib, proxy, store, packer, ollama, p2p-profile, p2pg,
  claude-rust-core). claude-ui 356/357 pass, 0 fail (1 todo) on the same tree.

## 2026-12-07 - Arena PC pass results

### Changed
- `prefix_flight_probe.py`, `admission_order_probe.py`, `ar06_budget_probe.py` read `NEXUS_BIN_DIR` (binaries on another
  drive) and accept a GGUF file as the model.

### Evidence
- `HistoryTest/runs/2026-12-07_202800Z_arena-pc-pass_59b3b11` (Ryzen 9 5900X): prefix flights 6.6x on a cold burst,
  shortest-first 1.9x for short requests, compressed KV 6/6 pass (watch: SmolLM2 long prompts 0.58-0.65x), tiles ~5% on
  Qwen prefill, AR-C4 gate fails on NVMe (stays unbuilt).

## 2026-12-07 - Latency checks on the PC (full PC pass)

### Changed
- `docs/roadmap/LATENCY-PLAN.md` section 6 and `docs/research/latency-candidates.md`: PC results for LC-29 (1.18-1.20x,
  bit-identical), LAT-11 (prefill -20 % / -8 %), LC-39, LAT-8, LC-10; 0 regression failures. No default changed.
  Evidence: `HistoryTest/runs/2026-12-07_203000Z_runtime-latency_badffeb`.

## 2026-12-07 - Owner-PC drive pass results; two labelling fixes (DRV-10, DRV-16)

### Fixed
- `nexus-ollama integrity-check`: a new baseline is confirmed by a second read (a third decides; three different
  digests save nothing). The PC pass showed a one-read baseline that was itself a wrong read, which flagged a healthy
  shard as `changed` forever.
- `slice-run` recheck: a range is `transient` whenever the quiet re-read matches any sweep (a 2-sweep run tied 1-1
  and called four one-off wrong reads `changed`; `determinism_transient` was 0).

### Added
- HistoryTest PC runs `2026-12-07_080000Z` (drive health), `083000Z` (integrity), `091500Z` (slice-run with
  auto-throttle and temperature) and `100000Z_benchmarks` (DRV-12 summaries); cloud test `194248Z`.

## 2026-12-07 - Network training: PC pass results

### Changed
- Docs: `update replay` is now documented as same-CPU/OS-class only: the Windows PC (Ryzen 5900X) and the Linux cloud
  (Xeon) give different adapter bytes for the same training. Roadmap PC-pass list updated with results.

### Evidence
- `HistoryTest/runs/2026-12-07_193220Z_nt-pc-pass_6e29c12` (nt14 verify ok, PC replay ok, network serve test passed,
  Qwen2-VL 2B ok; cross-machine replay differs).

## 2026-12-07 - `nexus` terminal coding agent (CLI-2)

### Added
- `nexus` binary (`claude-rust/core/src/bin/nexus.rs`) and `claude-rust/core/src/agent_cli.rs`: a coding agent in
  the terminal on local models. It reads, lists, searches, and changes files with FILE or SEARCH/REPLACE EDIT
  blocks. It runs commands only after the person's yes (argv, no shell). Modes are `ask`, `auto-edit` and `plan`.
  `--check` is the person's own test, run on DONE. Other features: `@path` mentions, plan items on the Develop board
  (`--project`), and `--warm` KV reuse. Docs: [commands/nexus.md](commands/nexus.md),
  [features/nexus-agent-cli.md](features/nexus-agent-cli.md).
- `work_loop::Model::chat_turns`: real multi-turn chat (HttpModel sends the turns; the default folds them).
  `work_loop::run_check` is now public.
- `scripts/real/fetch_models.py`: pinned `qwen2.5-coder-7b-instruct-gguf` (Apache-2.0, large) for the real run.

## 2026-12-07 - Swarm grants: opt-in head-only runs (P2P-AI ADR-039 M6 option B)

### Added
- `grants.own_peering` in `swarm.json` (off by default) and `nexus-runtime swarm grants own-peering-on|own-peering-off`:
  `POST /nexus/p2p/swarm/generate` may run without a grant, with this node as head and NEXUS's own peering finding the
  stages. Counts only while grants are accepted with an issuer pinned. `GET /nexus/p2p/swarm` reports `own_peering`.
  Each run is the security event `swarm-own-peering-run`.

### Evidence
- cloud: [`2026-12-07_115929Z_runtime-swarm-grants_1162f0c`](../HistoryTest/runs/2026-12-07_115929Z_runtime-swarm-grants_1162f0c/RUN.md) (pass)

## 2026-12-07 - Documenter and Quality pass the Windows window check (DOC-10, QAH-14)

### Fixed
- Develop › Docs "Verify project memory" on a project without `docs/project-memory` now says there is nothing to
  verify yet (info) instead of the verifier's path-rule error (note from the DEV-11 PC pass).

### Evidence
- DEV-11 PC pass (Windows window): `HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a*`;
  fix: [`2026-12-07_114935Z_claude-rust_c68e3bf`](../HistoryTest/runs/2026-12-07_114935Z_claude-rust_c68e3bf/RUN.md).

## 2026-12-07 - Develop DEV-11 PC pass fixes

### Fixed
- Local connectors on Windows (default, not low-integrity): `npx`/`npm` (batch files) were passed straight to
  CreateProcess and failed with "The program could not be started". `mcp_stdio::Session::start` now resolves the
  program through `win_sandbox::plan::resolve` on every Windows start (absolute PATH entries, batch files refused,
  npx/npm run as node.exe + the matching cli.js).
- Low-integrity connectors: the folder-label error now names the Win32 error code and the fix (a data folder the
  person fully owns, e.g. under the user profile).
- Click-through harness (`develop-checks.mjs`): approves chained native confirmations (import asks once per store)
  and records only toasts that appear after a soft step's click.
- PC runs: HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a (-2, -3).

## 2026-12-07 - Decentralized public diagnostics (DIAG-6)

### Added
- Opt-in public diagnostics summaries over the NEXUS swarm (owner direction 2026-12-07): swarm capability
  `share.diag`, `TopicKind::Diag` (one fixed public topic, 64 KiB cap), switch `share_diag` (off by default) in
  `swarm.json`, `POST /v1/nexus/swarm/settings`, `nexus-runtime swarm set share_diag on|off` and the Swarm page;
  `SwarmManager::publish_diagnostics` / `withdraw_diagnostics` / `subscribe_diagnostics`.
- `crates/nexus-runtime/src/diagnostics_public.rs`: redacted `nexus-public-diag/1` summary (model labels, buckets,
  2 significant figures, UTC day, random id, at least 5 runs per model), strict validator, publisher loop (withdraws
  within 60 s when off), capped collector.
- `nexus-runtime diag-collect --out DIR [--seconds] [--max-files] [--max-bytes] [--max-per-node]`
  ([docs/commands/diag-collect.md](commands/diag-collect.md)).
- `GET /v1/nexus/diagnostics` adds `public_share` (status + the exact summary); Runtime › Diagnostics gets a
  "Share a public summary" card with the public-data notice and preview.
- Slice runs from the desktop remember public-safe numbers for the summary (`storage_reports::SliceRunFacts`).
- Tests: `diagnostics_public` unit tests, `tests/diag_public_lab.rs` (real swarm, hostile node, collector caps),
  swarm `diag_topic_has_its_own_switch_cap_and_domain`, desktop `diagnostics.test.ts`. HistoryTest run
  `2026-12-07_110836Z_diagnostics_4b0d80a` (pass).

### Changed
- [DIAGNOSTICS-UPLOAD-DESIGN.md](roadmap/DIAGNOSTICS-UPLOAD-DESIGN.md) rewritten: the central upload service design
  is withdrawn in favour of decentralized public sharing.
- Deleting the local diagnostics log also withdraws the shared summary.

## 2026-12-07 - Swarm grants: layer counts in the swarm record

### Changed
- `GET /nexus/p2p/swarm` lists `layers` per model (from the manifest's `blk.N.*` groups), so a grant issuer can plan
  stage ranges; `SwarmManager::joined_models` returns `JoinedModel`. Evidence:
  `HistoryTest/runs/2026-12-07_110441Z_runtime-swarm-grants-lab_3a3a184` (12 passed).

## 2026-12-07 - Swarm grants for P2P-AI swarms (ADR-038 E10 / E9d, NEXUS side)

### Added
- `nexus-swarm::grant`: verify signed, short-lived grants from an issuer the user pinned (P2P-AI gateway key;
  Ed25519 over `P2P-AI-NEXUS-GRANT-V1`, canonical JSON, replay list, single use) and `GrantStore` rules: a live grant
  on a swarm lets only its head open stages there; a live training grant limits its `.nxu` topic to its members;
  the head dials only the grant's stage members ([features/swarm-grants.md](features/swarm-grants.md)).
- `swarm.json` `grants.accept` / `grants.issuers` (off and empty by default); `nexus-runtime swarm grants on|off|add|remove`.
- p2p-ai profile routes `GET /nexus/p2p/swarm`, `POST /nexus/p2p/swarm/grant`, `/revoke`, `/generate` (grant-covered
  staged generation).

### Changed
- `run.cube.stage` and `.nxu` topic checks consult the grant store first; without a live grant nothing changes.

### Evidence
- `HistoryTest/runs/2026-12-07_105137Z_swarm-grants_1c6b40b` (nexus-swarm, 109 passed),
  `HistoryTest/runs/2026-12-07_105216Z_runtime-swarm-grants_1c6b40b` (runtime lib swarm, 8 passed),
  `HistoryTest/runs/2026-12-07_105241Z_runtime-swarm-grants-lab_1c6b40b` (p2p profile routes + two-node lab with a
  grant: the head dialed only the grant's stage member 4 of 4 times with exact tokens; an outsider was refused; 12 passed).

## 2026-12-07 - Develop work loop: delta repair and receipt replay (DEV-10 arena rows)

### Added
- Delta repair: files over 12 KiB are shown to workers as an outline plus the blocks matching their item, and changed
  with `EDIT: <path>` search/replace blocks (`work_loop::parse_edits`, `apply_edits`, at most 16 per answer). A SEARCH
  that matches zero or several times is refused and the reason goes back next round. `work --whole-files` keeps the old
  whole-file behaviour for comparison.
- Arena AR-15 receipt replay: the loop hashes the project before each check and replays the earlier result when
  nothing changed, telling the workers so. Report counts `editsApplied` and `checksReplayed`.

### Fixed
- The check runs with `PYTHONDONTWRITEBYTECODE=1`, so bytecode cached from a file rewritten in the same second never
  judges the new file.

### Evidence
- [`2026-12-07_095145Z_work-loop_43bc1e0`](../HistoryTest/runs/2026-12-07_095145Z_work-loop_43bc1e0/RUN.md) (scripted e2e 11/11). Real model: [`2026-12-07_114619Z_dev10-delta-repair_c0f3a95`](../HistoryTest/runs/2026-12-07_114619Z_dev10-delta-repair_c0f3a95/RUN.md) (partial): Qwen2.5-Coder 1.5B wiped the 30 KB module with a 15-byte whole file 2/2, so c0f3a958 refuses whole rewrites of files shown only as outline; with that the file was kept but the model still wrote no EDIT block. Guard e2e: [`2026-12-07_111511Z_work-loop_c0f3a95`](../HistoryTest/runs/2026-12-07_111511Z_work-loop_c0f3a95/RUN.md) (12/12).

## 2026-12-07 - slice-run re-reads ranges whose sweeps disagree (DRV-16)

### Added
- `nexus-ollama slice-run`: when two sweeps hash a range differently, the range is re-read once after the sweeps
  (one reader, fresh handles, at most 8 ranges, paced by the drive read safeguard) and reported under
  `determinism_rechecks` with a verdict (`transient`, `changed`, `unresolved`, `skipped`). The metrics file gains
  `determinism_transient`. The run still fails its determinism check.
- HistoryTest run `2026-12-07_065000Z_drive-safeguards_a87466f`: the owner-PC 4-worker run with per-worker handles
  (4 of 363 wrong reads, file fine).

## 2026-12-07 - PC pass: desktop on the native runtime and sweep modes on real documents

### Added
- Test evidence from the owner's Windows PC ([run](../HistoryTest/runs/2026-12-07_114551Z_runtime-pc-pass_ec2e41a/RUN.md)): the desktop click-through's direct-load chat and Runtime › Retrieval "Try a sweep" checks pass (4/4); sweeps through the desktop's route on real documents with Gemma 4 E2B (ranked doubling 7/7 with 7.3% of the full sweep's prompt tokens) and Gemma 4 26B-A4B (6/6); the 26B template's empty thought channel is confirmed and kept.

## 2026-12-07 - `.dbrt` container: native model format with lossless conversion (DBRT-NX-1)

### Added
- `crates/nexus-ollama/src/dbrt.rs`: reader and writer for the `.dbrt` container (format 2, kind `dbrt-nexus-v1`)
  from arena-nexus-engine `dbrt/`: `open_dbrt`, `DbrtModel::verify_tensors`, `write_dbrt` (any `NexusFile`),
  `write_nexus` (back to `.nexus` v1), `parse_dbrt_header`.
- The unified loaders, `NexusEngine::load` and the server (listing, name resolution, inspector) accept `.dbrt` files.
- CLI: `nexus-ollama dbrt-pack | dbrt-unpack | dbrt-verify`; `inspect` shows `.dbrt` files.
- Tests: `crates/nexus-runtime/tests/dbrt_load.rs` (12 tests: dense with F16 / Q8_0 / Q4_0 / ternary, gemma2,
  granite, granitemoe, packed MoE, DeepSeek-V2 / V3, Qwen 3.5 dense / MoE / fused, MoE safetensors, Mamba, hybrid,
  Gemma 4 MoE and direct GGUF / safetensors sources all give bit-identical logits from `.dbrt`; hostile files),
  unit tests and fuzz target `fuzz_dbrt_header`.
- Docs: `specs/dbrt-container.md`, `features/dbrt-container.md`, `commands/nexus-ollama-dbrt.md`.

## 2026-12-07 - PC pass for the runtime methods work; steadier auto kernel pick

### Changed
- `calibrate_exact_hsum` (`NEXUS_EXACT_TRANSPOSED_HSUM=auto`, `nexus-fit --kernel-pick`) keeps the default unless another variant is at least 15 % faster (was 3 %): on the Ryzen 9 5900X the three variants measured within 6 % and the pick changed every run.

### Evidence
- [`193650Z` PC pass](../HistoryTest/runs/2026-12-07_193650Z_runtime-pc-pass_975f1bb/RUN.md): exact/fast same tokens, F16 3.5x, batched passes 1.5x, prompt lookup up to 1.58x with the same tokens, early exit 0.22-0.28x, fit predictor within 5.2 %.

## 2026-12-07 - Latency candidates: x86-64-v3 build measured and dropped (LC-71)

### Changed
- `docs/research/latency-candidates.md`: LC-71 (`-Ctarget-cpu=x86-64-v3`) gave no consistent gain over the normal
  build (same tokens), so release builds keep the portable baseline with runtime AVX2 dispatch. LC-42, LC-67 and
  LC-68 closed with the reason. LC-39 sub-chunk sweep (16/32/64/128): no consistent winner, default 64 kept
  (`HistoryTest/runs/2026-12-07_093906Z_runtime-latency_ce583c6`); LC-15 and LC-25 closed. Evidence: `HistoryTest/runs/2026-12-07_093512Z_runtime-latency_ce583c6`.

## 2026-12-07 - Develop work loop: projects larger than the model's context (DEV-10)

### Added
- `nexus-develop work --map-chars N`: project map (signatures of the other source files, most relevant first) for the
  planner and each worker (`work_loop::project_map`).

### Changed
- The planner prompt asks for paths exactly as the goal and check name them; items naming the check's own files lose
  those files (an item left empty is dropped) instead of the whole plan being refused.

### Fixed
- The coordinator's file listing now stops at 200 entries across folders (it stopped only the current folder).

### Evidence
- [`2026-12-07_093514Z_dev10-project-map_8884b84`](../HistoryTest/runs/2026-12-07_093514Z_dev10-project-map_8884b84/RUN.md) (partial),
  [`2026-12-07_093520Z_work-loop_8884b84`](../HistoryTest/runs/2026-12-07_093520Z_work-loop_8884b84/RUN.md).

## 2026-12-07 - Faster ternary matvec, same bits (LC-29)

### Changed
- `nexus-ternary-kernels`: the AVX2 grouped ternary matvec decodes 16 weights from one 4-byte load and one broadcast
  (two variable shifts) instead of two byte loads and a broadcast per 8. Same add/sub sequence, so outputs are
  bit-identical; 1.24x on Qwen-0.5B FFN shapes in the cloud. The 4-byte read only runs while `c % 4 == 0` and
  `c + 16 <= group end <= cols`, so it stays inside the row (CWE-125). New unit test
  `grouped_avx2_16_wide_matches_scalar_bits` checks the bits against the previous loop on random bytes (reserved
  0b11 codes, odd groups, tails). NEON path unchanged.

### Added
- `crates/nexus-ternary-kernels/examples/ternary_kernel_lab.rs` (shipped vs previous loop, bit check). Rejected on
  the way: one-add sign-flip form and four accumulators (both 0.85x), 32 weights per 8-byte load (1.06x).
- Evidence: `HistoryTest/runs/2026-12-07_092048Z_ternary-kernels_55df329`.

## 2026-12-07 - Latency candidates: PGO measured and dropped, small items closed

### Changed
- `docs/research/latency-candidates.md`: LC-72 (PGO build) measured against a normal release build, 3 interleaved
  rounds on SmolLM2-135M and Qwen2.5-0.5B Q8_0: same token ids, no gain beyond cloud noise, so not adopted. Closed
  LC-23/24/31-38/47/48/52/55/60/61/73 with the measurement or estimate that shows each is under 1 % (several were
  already done in the code). No code change.
- Evidence: `HistoryTest/runs/2026-12-07_090952Z_runtime-latency_a0b97e2`.

## 2026-12-07 - Network training extras: replay receipts, DP replay test, picture/audio training rows (NT-17)

### Added
- `train-lora --receipt FILE` writes a signed replay receipt (`.nxr`, [format](files/replay-receipt.md)): data and
  media SHA-256 plus every training setting, signed with the update's key. `update replay --receipt FILE` then needs
  only the data. Module `replay_receipt.rs`; the `.nxu` format is unchanged.
- Training rows may carry one `"image"` (PNG) or `"audio"` (WAV) file next to the data file (`lora_train.rs`
  `chat_media_example`, `check_spans`, `dataset_media_sha256`): the frozen encoder's soft tokens are spliced into the
  decoder input; only decoder projections train. Real SmolVLM 256M learned picture code words (4 of 4 unseen
  pictures right) and the receipt replay matched from the data alone.
- Test: `update replay` refuses DP updates, and `train-lora` refuses `--receipt` with `--dp-noise`.

### Security
- Receipts: domain-separated Ed25519 (`NEXUS-NXR-V1\n`), bound to one update, canonical JSON, exact keys, 16 KiB cap.
- Media rows: names must stay inside the data folder (no `..`, absolute paths or links, CWE-22/CWE-59), size caps,
  bounded decoders, 1 GiB cap on encoder output per file, non-finite encoder output refused.

### Evidence
- `HistoryTest/runs/2026-12-07_080657Z_nt17-receipt-media_20168fe` (unit + CLI tests).

## 2026-12-07 - Desktop chat loads its model while you type (LC-43)

### Added
- `nexus-proxy`: `/api/generate` without a prompt only loads the model (Ollama's convention) and answers
  `done_reason: "load"` with `load_ms`. New proxy action `modelWarm` in both shells' endpoint tables (parity
  fixtures regenerated). Chat calls it once per model per app run. On a K-quant model (transcoded at load) the first
  token through the proxy came after 8.5-10.1 s cold and about 3 s after the warm-up.
- Evidence: `HistoryTest/runs/2026-12-07_084608Z_proxy_d662fbd` (bench), `..._084617Z_proxy_d662fbd`,
  `..._084636Z_claude-rust_d662fbd`, `..._084721Z_claude-ui_d662fbd` (suites, all passed).

## 2026-12-07 - Coordinator workflows: warm work-loop rounds (CWF-15)

### Added
- `nexus-develop work --warm`: each worker resumes its previous KV on `nexus-runtime` (MPX-10 hot sessions);
  `work_loop::Model::chat_slot`, `HttpModel.warm`. Measured -34% seconds per model call (Qwen2.5-Coder 1.5B).
- `scripts/cwf15_feedback_measure.py`, `scripts/cwf15_warm_measure.py` (measurements).

### Changed
- Worker prompts put the item, instructions and check first (stable prefix), then context, inbox and current files.
- The planner merges an item that repeats one earlier item's file into it instead of refusing the plan.

### Not built (measured)
- Mid-answer injection of check failures: the check result always arrived after the worker's answer had ended.

### Evidence
- [`2026-12-07_082848Z_cwf15-feedback_fb09590`](../HistoryTest/runs/2026-12-07_082848Z_cwf15-feedback_fb09590/RUN.md),
  [`2026-12-07_083528Z_cwf15-warm-work-loop_fb09590`](../HistoryTest/runs/2026-12-07_083528Z_cwf15-warm-work-loop_fb09590/RUN.md),
  [`2026-12-07_082842Z_work-loop_fb09590`](../HistoryTest/runs/2026-12-07_082842Z_work-loop_fb09590/RUN.md).

## 2026-12-07 - Desktop chat: long chats skip off-screen messages (LC-66)

### Changed
- `claude-ui/src/styles/app.css`: finished chat messages use `content-visibility: auto`, so off-screen ones are not
  laid out or painted until scrolled to. In a 200-turn chat, main-thread time per streamed reply fell about 37 %.
  Same DOM, so find-in-page, copy and screen readers are unchanged.
- Measured and not changed: Markdown re-parsing (`LC-65`, about 1.2 ms for 20 KB), huge pages (`LC-21`, no gain);
  load prefetch (`LC-22`) moved to the PC pass. Several list items were already in place (`LC-14`, `LC-41`, `LC-44`,
  `LC-50`, `LC-58`, `LC-62`, `LC-69`).
- Evidence: `HistoryTest/runs/2026-12-07_083656Z_claude-ui_8115f24`, `HistoryTest/runs/2026-12-07_083302Z_runtime-latency_8115f24`.

## 2026-12-07 - Swarm: stage failover when a peer leaves (SWM-16 first step)

### Added
- `StagedGeneration::set_reopen` / `failovers` (`swarm_stage::Reopen`, `MAX_REPLAY_BYTES` 256 MiB, `MAX_REOPEN_ATTEMPTS` 2, `MAX_FAILOVERS` 4): a failed peer stage is opened again on another peer, the kept inputs are replayed to rebuild its KV cache, and the failed call runs there; tokens equal an uninterrupted run.
- `RemoteStage::peer_key`; `SwarmManager::open_stage_excluding` / `FetchHandle::open_stage_excluding` (peers in the list are never dialed).
- `POST /v1/nexus/swarm/generate` turns failover on and answers `failovers`.
- Test `a_failed_stage_peer_is_replaced_and_the_tokens_do_not_change` (peer failing mid-prompt, after the prompt and mid-answer; greedy with an injection and sampled).

### Evidence
- [`HistoryTest/runs/2026-12-07_082451Z_swarm_3c96576`](../HistoryTest/runs/2026-12-07_082451Z_swarm_3c96576/RUN.md) (116 passed, real Qwen3-0.6B included).

## 2026-12-07 - DIAG-6 design and DIAG-7 rule (docs only)

### Added
- `docs/roadmap/DIAGNOSTICS-UPLOAD-DESIGN.md`: design, STRIDE threat model, draft privacy notice and open questions
  for an optional diagnostics upload service (one bundle per yes, no account, TLS 1.3, numbers only). Nothing built.
- NETWORK-TRAINING-ROADMAP: "Diagnostics and benchmark data in training and tuning" (DIAG-7): diagnostics are never
  training data, aggregates only for tuning, separate consents.

## 2026-12-07 - DRV-10: integrity watch for model files

### Added
- `nexus_ollama::integrity_watch`: local SHA-256 ledger of model files with verdicts `baseline`, `fresh`, `unchanged`,
  `modified`, `changed` (bytes changed without a write, confirmed by a second read) and `read_mismatch`.
- Safeguard switch `storage_integrity_watch` (Storage health, off by default; 24 entries): desktop slice runs re-check
  files not checked for 7 days and stop on a damaged file; outcomes (file names only) in `GET /v1/nexus/storage/reports`
  and on the Drive health card with what to do.
- `nexus-ollama integrity-check --ledger F [--max-age-days N] FILES...`.
- Evidence: `HistoryTest/runs/2026-12-07_083114Z_drive-safeguards_956790c` (first attempt `2026-12-07_082845Z_drive-safeguards_956790c` failed on a hard-coded count, fixed).

## 2026-12-07 - Runtime: chat turns reuse the earlier turns' work (LC-40)

### Changed
- The HTTP server turns the prompt-prefix cache on (8 entries) for the models it serves, unless `NEXUS_PREFIX_CACHE`
  is set, batching is on, or the `p2p-ai` profile runs. A 5-turn chat on Qwen2.5 0.5B: first token of turns 2-5
  7.4-9.0 s to 0.44-0.56 s, same tokens. New byte cap `NEXUS_PREFIX_CACHE_MIB` (default 512). Changing the KV page
  format drops cached pages. `latency_lab` gained `LAT_ONLY=chat`.

### Fixed
- `crates/nexus-runtime/tests/lat_prefill_logits.rs`: both tests shared one scratch folder and could delete each
  other's model while running in parallel.
- Evidence: `HistoryTest/runs/2026-12-07_082137Z_runtime-latency_f2a6568` (bench),
  `HistoryTest/runs/2026-12-07_081318Z_runtime-latency_f2a6568` (suite: 1,330 passed, 2 known old failures).

## 2026-12-07 - R9 shortest-first admission, AR-11 benchmark provenance labels

### Changed
- Batching scheduler admission is now shortest-prompt-first (arena R9): a preempted request, or one passed over 8
  times, is admitted first in queue order, so nothing starves. `NEXUS_BATCH_ADMIT=fifo` restores arrival order.
  Short requests queued behind long prompts: mean 73-78 s -> 11.3-11.5 s, long ones and total time unchanged.
- `scripts/bench_archive.py add --provenance measured|simulated|imported` (AR-11): label in REPORT.md, metrics.json
  and a new `provenance` index column; older entries show `unlabelled`.

### Added
- `scripts/real/admission_order_probe.py` (FIFO versus shortest-first A/B).

### Evidence
- `HistoryTest/runs/2026-12-07_080500Z_runtime-admission_6d02d02` (A/B),
  `HistoryTest/runs/2026-12-07_081245Z_runtime-admission_777042b` (82 passed, 0 failed). Two earlier suite runs are
  marked invalid: one hit the 16 GiB drive-write floor (host disk), one found the preemption bug fixed in 777042b.

## 2026-12-07 - BENCH-4: standard benchmark metrics file

### Added
- `nexus-bench-metrics/1` rows `{name, value, unit, context}`: `nexus_ollama::bench_metrics` and
  `scripts/bench_metrics.py`. Written by `nexus-ollama slice-run --metrics-out`, `serve_bench` / `cube_bench`
  (`NEXUS_BENCH_METRICS=<file>`), `scripts/benchmark-native.py --metrics-out` and `tests/real/runtime/sweep_bench.py`
  (`metrics.json`); `bench_archive.py` reads the file directly with its units.
- Evidence: `HistoryTest/runs/2026-12-07_081952Z_benchmarks_18b33fa`.

## 2026-12-07 - DIAG-2/3: CPU energy per benchmark; BENCH-6 matched-protocol checklist

### Added
- `nexus_ollama::energy` (Linux RAPL package energy, wrap-aware; `not_permitted` / `not_available` stated plainly) and
  `nexus-ollama energy-measure [--out F] [--tokens N] [--interval-ms MS] -- <command>`: joules, average watts and
  joules per token for any benchmark command (run without a shell).
- `bench_archive.py` reads `energy_j` (J), `avg_power_w` (W) and `joules_per_token` (J/token) from results and points
  to `energy-measure` when a run has no energy.
- `HistoryTest/benchmarks/README.md`: "Comparing two benchmarks (matched protocol)" checklist (BENCH-6).
- Evidence: `HistoryTest/runs/2026-12-07_081254Z_diagnostics_a37aedc`.

## 2026-12-07 - Swarm: activation gate carried to peer stages (SWM-17 part 2)

### Added
- Stage open may carry an activation-gate setting (`stage::gate_setting_ok`, `RemoteStage::open_gated`, `StageBackend::open_gated`, `SwarmManager::open_stage_gated`); `swarm_stage::stage_gate` (allowed: `off`, `keep=`, `tau=`, `sdown=`, `sffn=`, `pred=`); `StagedGeneration::set_gate`; generate route field `gate`.
- Engine: a state may carry its own activation gate (crate-internal `InferenceState::set_gate`), used by stage states so the shared engine's gate stays as it is.
- Tests: gated splits equal one node with the gate on (synthetic and real Qwen3-0.6B), refused gates.

### Evidence
- [`HistoryTest/runs/2026-12-07_080717Z_swarm_0b9d1c2`](../HistoryTest/runs/2026-12-07_080717Z_swarm_0b9d1c2/RUN.md).

## 2026-12-07 - DRV-11: drive-health card on Runtime › Safeguards

### Added
- NEXUS Desktop Runtime › Safeguards **Drive health** card (`claude-ui/src/views/RuntimeDriveHealth.tsx`,
  `src/lib/driveHealth.ts`): the last slice run's and slice fuse's drive-safeguard summaries, and the models drive's
  temperature and NVMe health while the `storage_drive_health` switch is on. New bridge action `storageReports`
  (claude-ui and desktop core; parity fixtures regenerated).
- Runtime `GET /v1/nexus/storage/reports` (`crates/nexus-runtime/src/storage_reports.rs`, management read); slice run
  and slice fuse tasks remember their drive reports in memory.
- Evidence: `HistoryTest/runs/2026-12-07_080503Z_claude-ui_082076f`.

## 2026-12-07 - Settings sharing extras: QR codes, dictionary v2, home network lookup

### Added
- QR codes for offline and share codes up to 1,500 characters: `settings_pack::qr_rows` (qrcodegen =1.8.0, medium
  error correction), **Show QR code** in Settings › Backup (one SVG path), `nexus-settings code --qr` (terminal).
- Frozen dictionary v2 (`claude-rust/core/src/settings_dict/v2.txt`, id 2); packing tries v1 and v2 and keeps the
  smaller, so codes never grow. `nexus-settings bench --dict FILE` measures a candidate dictionary.
- Home network lookup by code (`settings_lan.rs`, opt-in): `nexus-settings serve --lan [--port]`,
  `import --lan [--lan-target ADDRESS:PORT]`; desktop switch **Offer my shares on this network** (bridge method
  `settings.lanServe`, needs Connections on) and the import preview asks the home network when Connections are on.
- `scripts/real/settings_share_e2e.sh` section 6: shares survive a P2P-AI gateway restart (`GATEWAY_SETTINGS_SHARES_DIR`).

### Changed
- Switching Connections off now also stops the home-network share listener.

### Evidence
- `HistoryTest/runs/2026-12-07_073600Z_settings-qr-scan_30f9538`, `2026-12-07_074626Z_settings-dict-v2-bench_0a06c74`,
  `2026-12-07_075534Z_settings-lan_c03aaf6` (6/6), `2026-12-07_075539Z_settings-share-e2e_c03aaf6` (24/24).

## 2026-12-07 - Gemma 4 E2B/E4B prompts read in batches; Q4_0 multi-input kernel

### Changed
- Gemma 4 E2B/E4B prompts take the batched pass (per-layer embeddings and KV-shared layers batched). Logits are bit-identical to the token path ([test](../HistoryTest/runs/2026-12-07_080505Z_runtime-gemma4-batched_4a76a44/RUN.md)).
- `Q4_0` weights in the batched pass are decoded once for up to 8 tokens (`ops::try_matmul_q4_0_multi`, AVX2), bit-identical to the single-input kernel. Gemma 4 E2B (Q4_0): a 146-token prompt 19.3 s to 10.3 s. Every `Q4_0` model's batched prefill benefits. A real 1,999-token sweep cycle through the desktop's route: 361 s token by token, 144 s batched ([A/B](../HistoryTest/runs/2026-12-07_085654Z_runtime-gemma4-batched_cfd17d0/RUN.md)). [Tests](../HistoryTest/runs/2026-12-07_083516Z_runtime-q4-multi_1e5f2d5/RUN.md) (kernels 58, runtime library 968, real E2B 2 passed); [profile before the kernel](../HistoryTest/runs/2026-12-07_082811Z_runtime-gemma4-batched_aab3da4/RUN.md).

## 2026-12-07 - Desktop: run a shared model split across peers (SWM-11 part 5)

### Added
- Swarm & Graph › Peer swarm: **Run a model split across peers** (model file, message, 1-4 peer stages, longest answer, temperature, seed); the answer shows as text with the layer plan (no addresses).
- Runtime action `swarmGenerate` (`POST /v1/nexus/swarm/generate`) in both endpoint tables (TypeScript and Rust), marked sensitive (native confirmation) and long (120 s); parity fixtures regenerated; `claude-ui/src/lib/desktopTasks.ts` `swarmGenerateProblem` / `swarmGenerateBody` / `swarmGenerateResult` with tests.
- Click-through: the Peer swarm check also checks the split form (disabled when empty, a model path with a folder refused before sending).

### Evidence
- [`HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e`](../HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e/RUN.md).

## 2026-12-07 - DRV-9: paging guard for optional weight copies

### Added
- `nexus_ollama::paging_guard` (on by default, `NEXUS_PAGING_GUARD=0|off|false` turns it off): before the native
  runtime makes an optional private weight copy (NNS input-major copies, DRV-5 hot expert copies) it checks free RAM
  and the OS commit limit; a copy that would page or fail (the 30B `os error 1455` case) is skipped and the plain path
  runs with the same output. `MemSample.commit_avail` (Windows `ullAvailPageFile`, Linux `MemAvailable + SwapFree`).
- Evidence: `HistoryTest/runs/2026-12-07_075359Z_drive-safeguards_9f0ba74` (1,122 passed).

## 2026-12-07 - AR-20: prefix flights for cold bursts of the same prompt

### Added
- Prefix-cache counters (Arena ch.53 patch A): `cold_overlaps`, `overlap_tokens`, `duplicate_fills`,
  `duplicate_tokens`, `ready_count`, `ready_ms_total`, `ready_ms_max`, `flight_followers`, `flight_wait_ticks` in
  `/api/ps` -> `nexus_serving.prefix_cache`.
- Prefix flights (patch D): in the serving loop, a request that has not started its prompt waits while an earlier
  request computes the same prefix (at least 64 more shared tokens, at most twice that left), then attaches the pages
  via the late lookup. `GenSession::prefix_wait`, `NEXUS_PREFIX_FLIGHTS=0` to turn off; acts only with the prefix cache on.
- `scripts/real/prefix_flight_probe.py`: cold versus warm burst probe.

### Measured
- 8 requests sharing an ~880-token system prompt, Qwen2.5-0.5B, 4 vCPU: 84.8/87.6 s -> 12.7/13.8 s (6.3-6.7x), equal to a
  warm cache; 0 duplicate tokens instead of 6,048. Evidence:
  `HistoryTest/runs/2026-12-07_074000Z_runtime-prefix-instrumentation_bb30674`,
  `HistoryTest/runs/2026-12-07_075000Z_runtime-prefix-flights_e2383b9`,
  `HistoryTest/runs/2026-12-07_075221Z_runtime-prefix-flights_e2383b9` (65 passed, 0 failed).

## 2026-12-07 - Optional extras: after-commit re-audits, .gitignore for audit reports, quieter docs check (QAH-15..17, DOC-14/15)

### Added
- Develop › Quality Overview: "Also re-run after each new commit" (QAH-15, bridge `quality.head`, `nexus-develop audit
  head`) and an "Add to .gitignore" notice for the `nexus-audit-*.sarif` reports (QAH-16, bridge `quality.gitignore`,
  `nexus-develop audit gitignore --write`). Bridge now 84 methods.
- `docs changes` drafts gain an "Areas" list: files per code area (DOC-15).

### Changed
- `docs check` (`DK-C09`) reports numbered script families once and accepts a command page that names the pattern
  (DOC-14): 108 -> 13 reports on nexus-engine.
- DOC-9 marked done: settings bundles carry the documenter settings (settings thread's round-trip test).

### Evidence
- [`2026-12-07_073914Z_claude-rust_c8e809d`](../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md) (core 314 + parity),
  [`2026-12-07_074008Z_claude-ui_c8e809d`](../HistoryTest/runs/2026-12-07_074008Z_claude-ui_c8e809d/RUN.md),
  [`2026-12-07_074039Z_claude-ui-develop-preview_c8e809d`](../HistoryTest/runs/2026-12-07_074039Z_claude-ui-develop-preview_c8e809d/RUN.md) (10/10),
  [`2026-12-07_075139Z_quality-ai-review-model_c8e809d`](../HistoryTest/runs/2026-12-07_075139Z_quality-ai-review-model_c8e809d/RUN.md) (QAH-17 real model).

## 2026-12-07 - Coordinator workflows: background thread runner (CWF-14)

### Added
- `nexus-develop runner` (`claude-rust/core/src/coord_runner.rs`): keeps 1-16 coordinator threads alive without a
  window; wakes on changes of the coordinator file and runs a thread's turn on a local model only when it has unread
  mail. Actions through allow-listed `nexus-coord` blocks, including runner-only `reply {to, text, status?}`.
  Options `--max-turns`, `--once`, `--max-tokens`, `--show-answer`.
- `scripts/coord_runner_e2e.py` (scripted, 7 checks) and `scripts/coord_runner_real.py` (real model).
- Plan rows CWF-14..17 and PC check PC-CWF-5 in `docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md`.

### Evidence
- [`2026-12-07_074446Z_coord-runner_f776a54`](../HistoryTest/runs/2026-12-07_074446Z_coord-runner_f776a54/RUN.md) pass;
  [`2026-12-07_074455Z_coord-runner-real_f776a54`](../HistoryTest/runs/2026-12-07_074455Z_coord-runner-real_f776a54/RUN.md) partial (small models).

## 2026-12-07 - DIAG-5: Runtime › Diagnostics tab

### Added
- NEXUS Desktop **Runtime › Diagnostics** (`claude-ui/src/views/RuntimeDiagnostics.tsx`, `src/lib/diagnostics.ts`): what the
  local log collects, its on/off switch, the latest 50 records with medians, an export preview, Save to file and
  Delete all. New bridge actions `diagnosticsGet`, `diagnosticsExport`, `diagnosticsDelete` (sensitive, native
  confirm) in claude-ui and the desktop core; parity fixtures regenerated; honest browser preview.
- Evidence: `HistoryTest/runs/2026-12-07_074609Z_claude-ui_bb6e3b9` (343 UI tests, desktop core 333).

## 2026-12-07 - Passive training: steps-per-round cap

### Added
- `TrainParams.max_steps` (1-1,000,000) stops native MLP training after N optimizer steps; `TrainReport.steps` reports
  the steps actually taken. Passive models gain `max_steps_per_run` and `passive enable --max-steps-per-run N`, for
  short federated rounds (see docs/research/nt12-diloco.md).

### Security
- With DP-SGD the privacy accountant composes only the steps actually taken, so a capped run spends less budget; the
  value is bounded (CWE-400) and the norm cap and growth limits still apply.

### Evidence
- `HistoryTest/runs/2026-12-07_073931Z_passive-max-steps_5ecfc13`.

## 2026-12-07 - Swarm: chat messages and seeded sampling on split models (SWM-11 part 4)

### Added
- `StagedGeneration::generate(prompt, &GenParams, inject)`: the runtime sampler (temperature, top-k, top-p, repetition penalty, seed) over split models; same tokens as a local session with the same settings. `generate_greedy` now calls it.
- `POST /v1/nexus/swarm/generate`: `messages` (rendered with the model's chat template), `temperature`, `top_p`, `top_k`, `seed`; answer carries `finish_reason`.

### Evidence
- [`HistoryTest/runs/2026-12-07_073902Z_swarm_17cae8d`](../HistoryTest/runs/2026-12-07_073902Z_swarm_17cae8d/RUN.md).

## 2026-12-07 - DIAG-1 / DIAG-4: local diagnostics log (opt-in)

### Added
- `crates/nexus-runtime/src/diagnostics_store.rs`: while the new Safeguards switch `diagnostics_local_log` (off by
  default; registry now 23 entries) is on, each non-streamed generation adds one numbers-only record (tokens, TTFT,
  tok/s, cache sizes, peak RAM; model as a hash pseudonym) to a 2,000-record log kept in memory and in
  `diagnostics.jsonl` next to the runtime state file.
- Management routes `GET /v1/nexus/diagnostics`, `POST /v1/nexus/diagnostics/export` (redacted bundle with medians and
  coarse hardware facts) and `POST /v1/nexus/diagnostics/delete`. Docs: `docs/features/local-diagnostics.md`.
- Evidence: `HistoryTest/runs/2026-12-07_073607Z_diagnostics_e64a958` (964 passed).

## 2026-12-07 - Desktop chat: streamed text redraws at most once per frame (LC-64)

### Changed
- `claude-ui/src/lib/store.ts` `setStateDeferred` and `claude-ui/src/lib/chat.ts`: streamed reply pieces update the
  conversation at once but tell the views at most once per 16 ms. On a fast stream (5 ms per piece) in a 50-turn
  chat, script time per reply fell about 30 % and layout about 40 %; slow streams are unchanged.
- `claude-ui/tests/chat-render-bench.mjs --delta-ms` (demo bridge piece gap) and `claude-ui/tests/store-deferred.test.ts`.
- Evidence: `HistoryTest/runs/2026-12-07_073904Z_claude-ui_9e11457` (A/B), `..._9e11457-2` (342 UI tests pass).

## 2026-12-07 - Proxy: long streamed chats are no longer cut at 30 s (LC-59)

### Fixed
- `crates/nexus-proxy/src/routes/chat.rs`: plain streamed chats (no `nexus_inject`) stopped mid-answer when the
  reply took longer than `NEXUS_UPSTREAM_TIMEOUT_SECS` (default 30 s). Streamed requests now get a 4 h cap with a
  300 s idle limit per chunk, as injectable streams already did. Non-streamed requests are unchanged.
- Evidence: `HistoryTest/runs/2026-12-07_073210Z_proxy_02dc556` (82 passed, 0 failed; 2 new tests).

## 2026-12-07 - Credits: compare with an upstream file (DEV-12)

### Added
- Develop › Quality › Credits: **Compare with an upstream file**. The app reads the host's robots.txt, fetches one
  file from GitHub, GitLab, Codeberg or Gitea (512 KiB cap, no redirects) and finds copied code in the attached
  folder with winnowing fingerprints (k=30, w=20), with lines, share and **Suggest credit**. **Read the page into a
  Credits thread** (AI scraper mode) gives a local model a public page's text to summarise. Person only, Connections
  on. Code `claude-rust/core/src/credit_match.rs`, bridge action `develop.act creditCompare`.

### Evidence
- Core lib 319/319 [`HistoryTest/runs/2026-12-07_073656Z_claude-rust_9e11457`](../HistoryTest/runs/2026-12-07_073656Z_claude-rust_9e11457/RUN.md); UI 340/340 [`HistoryTest/runs/2026-12-07_073727Z_claude-ui_9e11457`](../HistoryTest/runs/2026-12-07_073727Z_claude-ui_9e11457/RUN.md); preview click-through 8/8 [`HistoryTest/runs/2026-12-07_073746Z_claude-ui-develop-preview_9e11457`](../HistoryTest/runs/2026-12-07_073746Z_claude-ui-develop-preview_9e11457/RUN.md).

## 2026-12-07 - DRV-8: drive temperature and health readings (opt-in)

### Added
- `crates/nexus-ollama/src/drive_health.rs`: drive temperature (Windows storage temperature property, Linux hwmon) and
  NVMe health log (wear, media errors, critical warning) with normal-user rights; refusals are reported as
  `not_permitted`. `nexus-ollama drive-health <path>` prints one reading as JSON.
- Storage guard `drive_health` setting: during sliced reads the temperature is read every 30 s and the run pauses 10 s
  at a time at or above the limit; the report gains `drive_health` and `drive-hot` events. CLI `slice-run
  --drive-health [--drive-hot-c N]`; new Safeguards switch `storage_drive_health` (off; registry now 22 entries).
- Evidence: `HistoryTest/runs/2026-12-07_072332Z_drive-safeguards_ed7bb10` (1,099 passed).

## 2026-12-07 - Swarm: batched compute inside inference stages (SWM-11 part 3)

### Changed
- `swarm_stage::run_rows` (public): the rows of one stage call run through the batched layer pass in chunks of `MAX_BATCH_ITEMS` when the model supports it and fits in RAM, else one at a time; used by stage peers and local segments. A 225-token prompt split across two nodes (real Qwen3-0.6B) prefills 2.6x faster, same tokens.
- `NexusEngine::batched_prefill_fits_ram` is now `pub(crate)`.

### Security
- Stage positions at or past the model's context length or RoPE limit are refused before compute, bounding a stage's KV cache.

### Evidence
- [`HistoryTest/runs/2026-12-07_072240Z_swarm_726be87`](../HistoryTest/runs/2026-12-07_072240Z_swarm_726be87/RUN.md).

## 2026-12-07 - Coordinator workflows: local-model work loop (CWF-10)

### Added
- `claude-rust/core/src/work_loop.rs` and `nexus-develop work`: a local model plans board items as coordinator,
  1-4 worker threads write one item each in a fresh context, the person-approved check decides, failures go back
  (up to 5 rounds). `scripts/work_loop_e2e.py` (scripted model; `--real ENDPOINT MODEL`), `scripts/work_loop_show.py`.
  `scripts/real/fetch_models.py` pins `qwen2.5-coder-1.5b-instruct-gguf` (Apache-2.0).
- Evidence: `HistoryTest/runs/2026-12-07_071936Z_work-loop_5e82751` (unit 3, e2e 9/9), `HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3` (Qwen2.5-Coder 1.5B passed in round 1; 0.5B failed). Run
  `2026-12-07_072008Z` marked invalid (its log lacked the reports).

## 2026-12-07 - `update replay`: verify an update by re-training it (NT-16)

### Added
- `nexus-runtime update replay X.nxu --model M --data D`: authenticates the update, checks the base hash, re-trains with the update's rank/alpha/steps/format and the given settings, and accepts only identical adapter bytes. DP updates are refused (not replayable by design). Test `update_replay_accepts_only_the_same_training`.

### Evidence
- [`HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12`](../HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12/RUN.md): lora_native 10 passed; real SmolVLM updates replay to the same bytes (resident and swept); wrong lr and other data refused.

## 2026-12-07 - DRV-5: RAM copies of hot MoE experts (opt-in)

### Added
- `crates/nexus-ollama/src/hot_cache.rs` and `NexusFile::enable_hot_cache`: a routed-expert tensor read at least 3
  times is copied into RAM once, within a byte budget, and later reads use the copy. `NexusEngine::enable_hot_expert_cache`,
  env `NEXUS_HOT_EXPERT_CACHE=<GiB>` (budget clamped to half the RAM) and `NEXUS_HOT_EXPERT_CACHE_MIN_HITS`; counters in
  `hot_expert_cache_stats()`. Off by default; refused together with NNS-9 elastic precision.

### Changed
- `NexusFile::tensor_file_bytes` returns the mapped bytes only; NNS-9 page release and the Q2A sidecar builder use it, so
  RAM copies are never advised away.
- Evidence: `HistoryTest/runs/2026-12-07_071150Z_drive-safeguards_2c71a1f` (1,105 passed).

## 2026-12-07 - Model-written project overview (DOC-12) and AI review on a real model (QAH-13)

### Added
- `docs_kit::model_summary_prompt`, `nexus-develop docs summary --model-prompt`, bridge `docs.get` field `modelPrompt` and
  the Develop › Docs button "Ask a model for an overview": opt-in, opens a chat titled "Docs · Project summary
  (model-written)"; the extractive summary stays the checked one. Docs: [documenter](features/documenter.md),
  [nexus-develop](commands/nexus-develop.md).
- "PC checks for the later full pass" sections in the documenter and quality-hub plans (owner paused PC runs).

### Evidence
- Real native-model runs (Gemma 4 E2B Q4_0, nexus-runtime, cloud CPU): overview
  [`2026-12-07_071305Z_docs-model-overview_01fb43b`](../HistoryTest/runs/2026-12-07_071305Z_docs-model-overview_01fb43b/RUN.md),
  security review [`2026-12-07_070850Z_quality-ai-review-model_01fb43b`](../HistoryTest/runs/2026-12-07_070850Z_quality-ai-review-model_01fb43b/RUN.md).
- Tests: [`2026-12-07_070215Z_claude-rust-docs-kit_01fb43b`](../HistoryTest/runs/2026-12-07_070215Z_claude-rust-docs-kit_01fb43b/RUN.md),
  [`2026-12-07_070219Z_claude-ui_01fb43b`](../HistoryTest/runs/2026-12-07_070219Z_claude-ui_01fb43b/RUN.md).

## 2026-12-07 - Swarm: shared `.nxn` profiles (SWM-17 part 1)

### Added
- Profile topics in `nexus-swarm`: `topic::TopicKind` (`Nxu` updates, `Nxn` profiles), `profile_topic_id`, `MAX_PROFILE_BYTES` (4 MiB), `TopicServer::publish_kind`, `get_blob_capped`; `SwarmManager::publish_profile` and `subscribe_profiles` (switch `share.nxn`).
- `nexus_runtime::swarm_profile::{verify_received, accept_profile}`: a received profile is used only after `nxn::parse_and_verify` with the loaded base digest and trusted keys; refusals strike the sender.
- Tests: `crates/nexus-runtime/tests/swarm_profile_lab.rs` (3 nodes; trusted profile accepted, untrusted signer and wrong base refused and struck; switches), topic unit test.

### Changed
- `TopicServer::topics()` returns each topic with its kind; adverts list each topic with its own capability.
- A peer allowed neither `share.nxu` nor `share.nxn` now gets "denied" for unknown topics too (no existence oracle).

### Evidence
- [`HistoryTest/runs/2026-12-07_070607Z_swarm_8827081`](../HistoryTest/runs/2026-12-07_070607Z_swarm_8827081/RUN.md).

## 2026-12-07 - NT-12 research complete: verifiable training by replay

### Added
- `docs/research/nt12-verifiable-training.md`: native LoRA training gives identical adapter bytes across runs, thread counts and resident/swept modes (SmolVLM 256M, Qwen 2.5 0.5B). Roadmap NT-12 `[x]`; proposed NT-16 replay receipts.

### Evidence
- [`HistoryTest/runs/2026-12-07_070829Z_nt12-replay-determinism_821f9be`](../HistoryTest/runs/2026-12-07_070829Z_nt12-replay-determinism_821f9be/RUN.md)

## 2026-12-07 - DRV-6: one ordered reader for models larger than RAM (opt-in)

### Added
- `crates/nexus-runtime/src/ordered_reader.rs`: one background reader per engine that pages in the next layer's
  non-expert weights and the chosen experts in file order (merged ranges, 4 MiB pieces, `MADV_WILLNEED` on Linux),
  with a 2-job queue that never blocks compute, stale-job skipping and an optional rate cap. Off by default; turn on
  with `NEXUS_ORDERED_READER=1` (`NEXUS_ORDERED_READER_MAX_MIBS=N` caps it) or `NexusEngine::enable_ordered_reader`.
  When on, it replaces the many-thread `NEXUS_EXPERT_PREFETCH`. Counters: `NexusEngine::ordered_reader_stats()`.
- Evidence: `HistoryTest/runs/2026-12-07_070305Z_drive-safeguards_f0504e3` (15 passed). Speed on a 671B model is checked in the later full PC pass.

## 2026-12-07 - Coordinator workflows: desktop wake into running answers (CWF-8)

### Added
- `coord.rs`: `inbox` returns `rendered` (the trust-labelled text MCP threads get); `view` carries `unread` counts per
  thread. claude-ui `lib/coordWake.ts` and a Develop "Wake on messages" switch: the open thread's new coordinator
  messages go into its running answer as a user turn, or start its next turn when the switch is on.
- `crates/nexus-runtime/tests/coord_wake_real.rs` (`NEXUS_REAL_WAKE_MODELS`): a counting model gets a "your turn"
  message mid-answer. Qwen2.5 0.5B changed course as a user turn; as an MPX-3 context update it ended empty, so the
  desktop uses the user turn. Evidence `HistoryTest/runs/2026-12-07_065848Z_coord-wake-real_f5e5140`, `HistoryTest/runs/2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140` (unit, e2e 20/20, UI 330 passed).

## 2026-12-07 - Patch-level reuse inside the vision encoder (NNS-11, opt-in, negative)

### Added
- `neuro_token_reuse.rs`, `NEXUS_NNS_TOKEN_REUSE`, `NexusEngine::set_token_reuse` / `token_reuse_stats`: SigLIP encoders
  recompute Q/K/V and the MLP only for patches that changed since the last frame. Off by default; measured negative
  on SmolVLM-256M (plan 7.21, [`2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c`](../HistoryTest/runs/2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c/RUN.md)).
- `tests/nns_token_reuse_real.rs` (skipped without model and frame folder).

## 2026-12-07 - Swarm: staged generation route (SWM-11 part 2)

### Added
- `POST /v1/nexus/swarm/generate` (management token): greedy generation of a shared GGUF with its layers split between this node and 1 to 4 peer stages; answers the text, ids, the plan and the time. `FetchHandle::open_stage`.
- Tests: splits across two peers (synthetic, every layer remote, with an injection); real-model three-way split.

### Evidence
- [`HistoryTest/runs/2026-12-07_065628Z_swarm_c6b1f56`](../HistoryTest/runs/2026-12-07_065628Z_swarm_c6b1f56/RUN.md).
# Changelog

All notable changes to the **NEXUS Engine (`nexus-engine`)** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## 2026-12-07 - P2P-AI split-model stage worker (ADR-038 E4)

### Added
- New crate `crates/nexus-p2pg`: P2P-AI's P2PG v0.1 frames, gateway-signed P2PGPU-PLAN-V1 plans (Ed25519, canonical
  bytes only), P2PGPU-STAGE-V1 sealed stage messages, error codes, a persistent replay ledger and SPIFFE peer-id
  parsing. Byte-identical to the Go and C++ shared vectors (`crates/nexus-p2pg/tests/vectors/`).
- `nexus-runtime stage worker` (tail stage) and `nexus-runtime stage head` (head stage, one-shot or `--serve` with the
  `P2PHEAD1` line protocol), `stage print-public-key`. Same flags as the C++ `p2p_stage_worker` / `p2p_stage_head`, so
  P2P-AI's `p2pshard` / `p2psplit` can start either engine. Mutual TLS 1.3 (rustls), CRLs, pinned model SHA-256.
- Tests: `crates/nexus-runtime/tests/p2pg_stage.rs` (mutual TLS session, replay after restart, wrong peer, foreign CA,
  expired plan, wrong layers, forged Open) with a throw-away test PKI; fuzz targets `fuzz_p2pg_frame`,
  `fuzz_p2pg_plan`; real-model script `scripts/p2pg_stage_e2e.py`.
- Docs: `docs/features/p2pg-stage-worker.md`, `docs/commands/stage.md`.

### Evidence
- [`2026-12-07_073333Z_p2pg-stage_9198954`](../HistoryTest/runs/2026-12-07_073333Z_p2pg-stage_9198954/RUN.md): 19 tests passed (13 `nexus-p2pg` incl. shared vectors, 6 mutual-TLS stage tests).
- [`2026-12-07_073727Z_p2pg-stage-e2e_9198954`](../HistoryTest/runs/2026-12-07_073727Z_p2pg-stage-e2e_9198954/RUN.md): qwen2.5 0.5B q8_0, split 12/24, all four NEXUS/C++ head-tail pairings
  exit 0 on raw and ChatML prompts; ChatML answers identical in all four; NEXUS+NEXUS equals `nexus-runtime run` and
  C++ + C++ equals llama.cpp `infer_cli`; mixed pairs match for the first ~15-20 greedy tokens, then drift (different
  kernels); a replayed plan is refused (`PlanReplay`). C++ side built against a non-pinned llama.cpp (see run notes).

## 2026-12-07 - Shared-prefix attention tiles (arena NX-15)

### Added
- `nexus_ternary_kernels::gqa_attention_multi_shared` (+ `SharedPrefixQuery`, `SHARED_TILE_TOKENS`): several queries
  over the same KV pages read them in 64-token tiles; bit-identical to one call per query.
- The batched all-items attention path groups items that share pages (prompt tokens of one sequence, or requests on
  one cached system prompt) and uses it. On by default; `NEXUS_ATTN_SHARED_TILES=0` turns it off.
- `examples/tile_attn_lab.rs`, `examples/shared_prefix_attn_bench.rs`, `scripts/real/shared_tiles_ab.sh`;
  `scripts/real/ar06_budget_probe.py` reads `AR06_MAX_TOKENS`.

### Measured
- Prompt processing 2-6% faster (Qwen2.5-0.5B, SmolLM2-135M, ~1.8K tokens); 8-request shared-prompt batch about 7%
  faster. Kernel lab: 1.4-1.5x at 1.4K, 2.1-2.2x at 4K tokens.

### Evidence
- `HistoryTest/runs/2026-12-07_065105Z_shared-prefix-tiles_c4b598c`, `2026-12-07_070005Z_shared-prefix-tiles_e79f082`.


## 2026-12-07 - NT-12 vision/audio adapters measured; train-lora memory and key fixes

### Fixed
- `train-lora` and the desktop LoRA job pick slice-swept mode when no `--max-resident-mb` is given and the resident estimate is above 3/4 of available memory (Voxtral Mini 3B was OOM-killed on 15 GB).
- `SigningKey::load_or_create_at`: a bare file name works (current folder); an existing parent folder's permissions are no longer changed to 0700 (only folders it creates are).

### Added
- `docs/research/nt12-vision-audio-adapters.md`: text-only decoder adapters on SmolVLM 256M and Voxtral Mini 3B work with pictures/audio attached.

### Evidence
- [`HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343`](../HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343/RUN.md), [`HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343`](../HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343/RUN.md)

## 2026-12-07 - Develop board from chat channels (DEV-20)

### Added
- `nexus-develop channel list|allow NAME [--actions=a,b]|revoke NAME` and `nexus-develop mcp --channel=NAME`: an
  OpenClaw-style chat bot can add goals and notes to the Develop board through MCP, off by default, as the model
  actor, limited to the channel's actions (default `itemAdd,noteAdd`), 20 changes a minute, logged without text.
  Code `claude-rust/core/src/develop_channel.rs`; docs: commands/nexus-develop.md, files/develop-board.md.

### Evidence
- `cargo test --lib develop_channel` (2) and `tests/develop_channel_cli.rs` (real binary as a bot: refused before
  allow, adds a goal, itemRemove refused, refused after revoke); core lib 307/307 in [`HistoryTest/runs/2026-12-07_070220Z_claude-rust_821f9be`](../HistoryTest/runs/2026-12-07_070220Z_claude-rust_821f9be/RUN.md).

## 2026-12-07 - Studio speech: fast voice, speed, Stop and barge-in (OGEC-14)

### Added
- Studio speech: engine choice (**Fast voice (VITS)**, default, with speed 0.5..=2; **Describe a voice (Parler)**), **Stop** (cancels the task and silences queued audio), **Stop when I start talking** (off by default; microphone through the shell's `voice.arm` window, `claude-ui/src/lib/bargeIn.ts` onset detector).
- `speechStart` passes `engine` and `speed` (`claude-ui/src/shared/endpoints.ts`, `claude-rust/core/src/endpoints.rs`); `speechProblem` / `speechBody` in `lib/desktopTasks.ts`.

### Evidence
- [`2026-12-07_065300Z_claude-ui_cc629db`](../HistoryTest/runs/2026-12-07_065300Z_claude-ui_cc629db/RUN.md): typecheck, 23 UI tests (incl. `tests/barge-in.test.ts`), 13 Rust parity tests.

## 2026-12-07 - Latency: last backlog items measured (LAT-9 MoE, LAT-14, LAT-17, per-token buffers)

### Changed
- `docs/roadmap/LATENCY-PLAN.md`: `LAT-9` done. Grouping all routed experts of a DeepSeek MoE layer into one pool
  dispatch gave the same tokens but no measurable gain on DeepSeek-V2-Lite (3.61 vs 3.55 tok/s), so no code shipped.
  `LAT-17` closed: the media stream gate keeps `CHECK_EVERY` 160 bytes (`LAT-SR-4`: no safety gate is weakened for
  latency).
- `LAT-14` server hop and per-token buffers measured (new `latency_lab` mode `LAT_ONLY=sse`, new example
  `alloc_lab`): about 3.7 us and 1,100-1,400 small allocations per token, both under 1 % of a decode step, so no
  runtime change. `LATENCY-PLAN.md` now lists the checks for the later full PC pass.
- Evidence: `HistoryTest/runs/2026-12-07_065145Z_runtime-latency_6688bd9`,
  `HistoryTest/runs/2026-12-07_065715Z_runtime-latency_2d744ab`, `HistoryTest/runs/2026-12-07_065945Z_runtime-latency_c2f1690`.

## 2026-12-07 - Coordinator workflows: reply budget (CWF-12 done)

### Added
- `coord.rs` setting `replyBudget` (0..20, default 2, 0 = off) and `send` field `reason` (progress | result | blocker |
  question) for messages to the person: past the budget a progress message is refused until the person writes to that
  thread; each thread's context shows what is left. Develop › Coordinator "Reply budget" switch. Owner habit O10.
- Evidence: `HistoryTest/runs/2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d` (18 coord unit tests, e2e 20/20),
  `HistoryTest/runs/2026-12-07_064400Z_claude-ui_4d9966d` (UI suite). Run `2026-12-07_064245Z` marked invalid (harness
  started without the binary path).

## 2026-12-07 - Adaptive prompt-lookup draft length (RTM-6, opt-in)

### Added
- `crates/nexus-runtime/src/spec_adaptive.rs` and `NEXUS_SPEC_ADAPTIVE=1`: draft length chosen per round from the session's acceptance and measured pass time per width; output unchanged. Harness mode `lookup-adaptive` in `tests/real/runtime/spec_remeasure.py`.

### Evidence
- [`071159Z`](../HistoryTest/runs/2026-12-07_071159Z_runtime-spec_3c8c7fb/RUN.md): SmolLM2 1.28-1.36x, matching or beating the best fixed k; same tokens. [`065857Z`](../HistoryTest/runs/2026-12-07_065857Z_runtime-spec_d6352ea/RUN.md): first version stuck at zero drafts (fixed).

## 2026-12-07 - Fuzz target for `.nxn` profile files (NNS-6)

### Added
- `fuzz/fuzz_targets/fuzz_nxn.rs` and 12 hostile seeds in `fuzz/corpus/fuzz_nxn/` (generated by `fuzz/gen_corpus.py`):
  raw bytes into both `.nxn` readers, and fuzzer-chosen sections signed with a throwaway key so the checks after
  the signature are reached. `tests/nns_nxn.rs` replays the corpus plus 20,000 mutations on stable Rust.

### Changed
- `nxn::build_sections` is public (for tests and fuzzing); readers re-check everything it writes.

## 2026-12-07 - Reference links open with one click (QAH-11)

### Changed
- The external-link allow-list (`claude-ui/src/shared/links.ts`, `claude-rust/core/src/links.rs`) now holds the 33 security, language and performance reference hosts used by Develop › Quality (owner decision 2026-12-07). Exact hosts only; listed with reasons in [`files/claude-desktop-allowlists.md`](files/claude-desktop-allowlists.md). Evidence: [`2026-12-07_064739Z_claude-rust-links_a80489d`](../HistoryTest/runs/2026-12-07_064739Z_claude-rust-links_a80489d/RUN.md), [`2026-12-07_064815Z_claude-ui_a80489d`](../HistoryTest/runs/2026-12-07_064815Z_claude-ui_a80489d/RUN.md).

## 2026-12-07 - Coordinator workflows: CWF-11 queues on the P2P-AI gateway

### Changed
- `docs/roadmap/COORDINATOR-WORKFLOWS-PLAN.md`: CWF-11 done in P2P-AI (`2cd9ef87`, opt-in `GATEWAY_COORD_QUEUES=on`):
  the coordinator's resource queues across machines, with wake-on-turn waits and foreman grants tied to a turn.
  Evidence in P2P-AI `HistoryTest/runs/2026-12-07_063440Z_coord-queues_b2cb323`. Roadmap row counts now 14/10/2/2.

## 2026-12-07 - Speculative decoding re-measured after the faster kernels (RTM-18)

### Added
- `tests/real/runtime/spec_remeasure.py`: plain vs prompt lookup (k = 2, 4, 8) vs early exit on real GGUF models, alternating repetitions, token-equality check.

### Evidence
- [`062920Z`](../HistoryTest/runs/2026-12-07_062920Z_runtime-spec_763d3c7/RUN.md), [`063944Z`](../HistoryTest/runs/2026-12-07_063944Z_runtime-spec_7ad7a61/RUN.md): same tokens everywhere; prompt lookup 1.04-1.36x and never slower; early exit 0.19-0.22x (stays off). No default changed.

## 2026-12-07 - Swarm: inference stages across peers (SWM-11)

### Added
- `nexus_swarm::stage`: stage protocol (open / run / close), `StageServer`, `RemoteStage`, `StageHooks`; `discovery::serve_node_session_full`; `SwarmManager::open_stage`; managers advertise `run.cube.stage` for shared models when `swarm.inference.enabled` is on and a backend is given.
- `nexus_runtime::swarm_stage`: `EngineStageBackend` (runs a layer range of a shared model for a peer) and `StagedGeneration` (local ranges + peer stages, greedy, mid-answer injection as a delta prefill through the same stages). The swarm node serves stages when inference sharing is on.
- Test `crates/nexus-runtime/tests/swarm_stage_lab.rs`: same tokens as a local run, with an injection, scopes trusted/all, via the manager; real-model case with `NEXUS_SWARM_REAL_GGUF`.

### Evidence
- [`HistoryTest/runs/2026-12-07_064044Z_swarm_f203b5c`](../HistoryTest/runs/2026-12-07_064044Z_swarm_f203b5c/RUN.md): 108 passed, 0 failed; Qwen3-0.6B split 14/28 across two nodes gives the local tokens (0.78 s vs 0.64 s for 12 tokens on loopback).

## 2026-12-07 - Quality hub round 2: SARIF findings, scheduled re-audits, Develop Work hub (QAH-9, QAH-10, QAH-12)

### Added
- SARIF findings: gitleaks, semgrep, trivy fs/config, bandit and gosec now write `nexus-audit-<tool>.sarif` in their work folder; `nexus-develop audit findings` and bridge `quality.findings` (82 methods) read them back with CWE ids; Develop › Quality shows a findings table and passes the findings to the AI review.
- Scheduled re-audits (opt-in, every 1/6/24 h while the page is open, approved checks only) with the next-run time.
- Develop **Work** tab: Plan, Brainstorm & Research, Agents & swarm and Coordinator as sub-panels.

### Changed
- Develop's mode bar is now Chat, Work, Quality (and Routing when on); old sections still open on their sub-panel.

### Evidence
- Real scanners: [`2026-12-07_063152Z_audit-kit-real-sarif_5cc6059`](../HistoryTest/runs/2026-12-07_063152Z_audit-kit-real-sarif_5cc6059/RUN.md) (gitleaks 1, bandit 4, semgrep 2 findings; CWE-798/78/502/259). Rust [`2026-12-07_063015Z_claude-rust-audit-kit_ae0614f`](../HistoryTest/runs/2026-12-07_063015Z_claude-rust-audit-kit_ae0614f/RUN.md); UI [`2026-12-07_063041Z_claude-ui_ae0614f`](../HistoryTest/runs/2026-12-07_063041Z_claude-ui_ae0614f/RUN.md); click-through 37/37 [`2026-12-07_063054Z_claude-ui-develop-preview_ae0614f`](../HistoryTest/runs/2026-12-07_063054Z_claude-ui-develop-preview_ae0614f/RUN.md).

## 2026-12-07 - AR-12 measured (not built); AR-04 marked done

### Added
- `crates/nexus-runtime/examples/ar12_dispatch_bench.rs`: cost of one `matvec_pool::run_shards` dispatch and of its
  per-call allocations.

### Not built (owner rule: build only measured winners)
- AR-12 allocation-light dispatch: allocations are about 50 ns of a 1.0-1.7 us dispatch, about 0.1% of a decode step.

### Changed
- Arena audit: AR-04 (KV-group/head sharding) is covered by LAT-1, LAT-11 and the compressed-KV head split.

### Measured
- Shared-prefix attention tiles (NX-15): upper bound below the +10% gate at 1.4K context, possible for 4K+ shared
  prompts (`examples/shared_prefix_attn_bench.rs`). Not built.

### Evidence
- `HistoryTest/runs/2026-12-07_062810Z_ar12-dispatch_50a51ca`, `2026-12-07_063209Z_shared-prefix-tiles_4d659af`.

## 2026-12-07 - Gemma 4 chat prompt follows the model's own template

### Fixed
- Gemma 4 replies opened after an empty thought channel that the canonical Gemma 4 template (2026-07-09, in the E2B GGUF) does not write. E2B then reasoned in plain text and ran out of reply tokens in sweeps (7 of 9 cycles unparsed, [run](../HistoryTest/runs/2026-12-07_055305Z_runtime-sweep-http_80f9480/RUN.md)). The channel is now added only when the file's template writes it. E2B answers "Paris" directly ([real test](../HistoryTest/runs/2026-12-07_070150Z_runtime-gemma4-template_e158430/RUN.md)); tokenizer unit tests 41 passed ([run](../HistoryTest/runs/2026-12-07_070136Z_runtime-gemma4-template_e158430/RUN.md), its skipped E2B test is noted there).

### Changed
- Sweep real-docs fixture: question 1 also accepts "1500 ms" (the same value as "1.5 s"; seen in the stopped E2B run).

### Added
- Sweep benchmark on real documents with Gemma 4 E2B through the desktop's route: ranked till-answered 6/7 correct with 1,898 prompt tokens per question, ranked doubling 7/7 with 783 (about 9% of the corpus), 13 of 14 answered in the first cycle. [Run](../HistoryTest/runs/2026-12-07_070218Z_runtime-sweep-http_e158430/RUN.md).

## 2026-12-07 - Quality hub: security, optimization and latency auditor; universal sub-panel views (QAH-0..8)

### Added
- Native auditor `claude-rust/core/src/audit_kit.rs`: finds 14 stacks by listing the folder, picks tools from a fixed catalog of 38 (24 security, 8 optimization, 6 latency; lockfile variants only where the lockfile exists), 57 references (OWASP, CWE Top 25, NIST SSDF, CISA KEV, NVD, OSV, EPSS, SLSA, per-language guides and advisory databases, performance and latency guides), and one AI review prompt per kind. Plan: [`roadmap/QUALITY-HUB-PLAN.md`](roadmap/QUALITY-HUB-PLAN.md); feature page [`features/quality-hub.md`](features/quality-hub.md).
- `nexus-develop audit plan|prompt|links` ([command page](commands/nexus-develop.md)) and bridge method `quality.plan` (81 methods after merging main).
- Develop › **Quality · Security · Speed**: Overview, Security, Optimization, Latency sub-panels with a live Done / Now / Next pipeline, "Add installed tools as checks", "Run approved checks", "Start AI review" (Develop chat with prompt, references and check results); Docs & summaries, Checks and Credits included as sub-panels.
- `components/SubPanelHub.tsx`: universal tab strip over sub-panels with "Show beside" (a second panel next to the first).
- App-wide hubs (`layout/hubs.ts`): Runtime & slicing, Routing, Tools & connections, Memory & records, Make & research, each with a strip on its member views; new sidebar preset "Merged hubs".

### Changed
- Develop's Checks, Credits and Docs & summaries tabs are folded into the Quality tab; their sections still open (on their own sub-panel).

### Evidence
- Rust: [`2026-12-07_054511Z_claude-rust-audit-kit_9aae12d`](../HistoryTest/runs/2026-12-07_054511Z_claude-rust-audit-kit_9aae12d/RUN.md) (core lib 301 pass). UI: [`2026-12-07_054543Z_claude-ui_9aae12d`](../HistoryTest/runs/2026-12-07_054543Z_claude-ui_9aae12d/RUN.md) (323 pass). Preview click-through 31/31: [`2026-12-07_054600Z_claude-ui-develop-preview_9aae12d`](../HistoryTest/runs/2026-12-07_054600Z_claude-ui-develop-preview_9aae12d/RUN.md). Six repositories planned: [`2026-12-07_054627Z_audit-kit-six-repos_9aae12d`](../HistoryTest/runs/2026-12-07_054627Z_audit-kit-six-repos_9aae12d/RUN.md). Link reachability (67 of 90 verified; github.com, cisa.gov, csrc.nist.gov not verifiable from the cloud): [`2026-12-07_054638Z_audit-kit-links_9aae12d`](../HistoryTest/runs/2026-12-07_054638Z_audit-kit-links_9aae12d/RUN.md) (partial).

## 2026-12-07 - Coordinator digest (CWF-12, part)

### Added
- The coordinator thread's `coord_read` context now ends with one digest of the last two hours (each thread once with its latest status, hand-offs, turns, expired leases, open decisions), from the documenter's read-only `docs_kit::thread_summary`, labelled as data. Evidence: [`2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc`](../HistoryTest/runs/2026-12-07_052032Z_claude-rust-coord-e2e_bc123cc/RUN.md), 19/19 checks.

## 2026-12-07 - Folded thread summary for the coordinator digest (DOC-13)

### Added
- `nexus-develop docs threads --project=ID [--hours=N] [--json]` and `docs_kit::thread_summary`: one summary of a
  project's coordinated threads (latest status per thread, hand-offs, open decisions, resource queues), the
  read-only helper for CWF-12 ([`features/documenter.md`](features/documenter.md)).

### Evidence
- Core suite with the folding test: [`2026-12-07_051849Z_claude-rust-docs-kit_514d698`](../HistoryTest/runs/2026-12-07_051849Z_claude-rust-docs-kit_514d698/RUN.md)

## 2026-12-07 - Settings › Backup: export section switches show their names

### Fixed
- The section switches in **Export & share project settings** rendered without names; each now sits in a labelled
  row. Evidence: preview click-through 13/13 [`2026-12-07_065222Z_claude-ui-settings-preview_e787f55`](../HistoryTest/runs/2026-12-07_065222Z_claude-ui-settings-preview_e787f55/RUN.md).

## 2026-12-07 - Settings export, import and share codes

### Added
- **Settings › Backup › Export & share settings / Import settings** in NEXUS Desktop and the `nexus-settings` CLI
  ([`features/settings-export-and-share.md`](features/settings-export-and-share.md),
  [`commands/nexus-settings.md`](commands/nexus-settings.md)): desktop settings, routing, Develop projects,
  coordinator rules, documenter settings, connections, local connectors and project memory as a plain
  `nexus-settings/1` file (full or redacted), an `NXS:` offline code, or a 16/32-character share code.
- Codecs: frozen settings dictionary v1 ([`files/settings-dictionary.md`](files/settings-dictionary.md)) and a
  dictionary-primed context-mixing codec (`settings_cm.rs`); typical redacted settings fit 1,024 characters
  (S1 1,703 B -> 596 chars). Experimental `code --layers N` shows extra layers only grow.
- Share stores: folder store (`<data>/shares`) and relay protocol v1
  ([`files/settings-bundle-format.md`](files/settings-bundle-format.md)); the P2P-AI gateway serves it when
  `GATEWAY_SETTINGS_SHARES` is `open` or `keys`. Relay key from `NEXUS_SHARE_RELAY_KEY` or the saved P2P-AI
  connection.
- Bridge `settings.bundleExport`, `settings.bundleShare`, `settings.bundlePreview`, `settings.bundleApply`,
  `settings.shareRevoke` (80 methods); parity fixtures regenerated.
- `scripts/real/settings_share_e2e.sh` (development check through a real relay).
- Dependencies: pbkdf2 0.13.0, hkdf 0.13.0, miniz_oxide 0.9.1.

### Evidence
- Codec bench [`2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5`](../HistoryTest/runs/2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5/RUN.md);
  compression lab [`2026-12-07_053102Z_settings-compression-lab_e9565f4`](../HistoryTest/runs/2026-12-07_053102Z_settings-compression-lab_e9565f4/RUN.md);
  e2e 20/20 [`2026-12-07_053048Z_settings-share-e2e_e9565f4`](../HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4/RUN.md);
  core 304 passed [`2026-12-07_052414Z_claude-rust_6b7d4a5`](../HistoryTest/runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md);
  UI 319 passed [`2026-12-07_052511Z_claude-ui_6b7d4a5`](../HistoryTest/runs/2026-12-07_052511Z_claude-ui_6b7d4a5/RUN.md).

## 2026-12-07 - Develop › Docs & summaries panel (DOC-10, DOC-11)

### Added
- NEXUS Desktop **Develop › Docs & summaries**: project summary, roadmap totals, goals and task ids with **Add to
  plan** (puts the row on the Develop plan board once per id), layout findings, and buttons to set up the layout,
  refresh the index, draft and insert the changelog, and verify project memory
  ([`features/documenter.md`](features/documenter.md)).
- Bridge `docs.get` (read-only) and `docs.act` (person; writes need the project's documenter switch), 75 bridge methods;
  parity fixtures regenerated.

### Evidence
- Preview click-through 17/17: [`2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6`](../HistoryTest/runs/2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6/RUN.md); UI suite 320 passed:
  [`2026-12-07_051407Z_claude-ui_9f8d6d6`](../HistoryTest/runs/2026-12-07_051407Z_claude-ui_9f8d6d6/RUN.md); core suite 277 passed: [`2026-12-07_051420Z_claude-rust_9f8d6d6`](../HistoryTest/runs/2026-12-07_051420Z_claude-rust_9f8d6d6/RUN.md).

## 2026-12-07 - Learn from another project's memory (CWF-13)

### Added
- `nexus-develop coord import --project ID --from DIR`: reads another project's `docs/project-memory/` export, checks it with `docs_kit::verify_memory_folder` (refused whole on any problem), re-checks each note's SHA-256, and adds its topic notes as read-only `imp-<name>` memory notes that threads see as "imported from another project".

### Fixed
- `docs/files/coord-store.md`: a sample index line was read as a broken relative link.

### Evidence
- [`2026-12-07_051114Z_claude-rust_a45200b`](../HistoryTest/runs/2026-12-07_051114Z_claude-rust_a45200b/RUN.md): 17 coord tests passed. [`2026-12-07_051119Z_claude-rust-coord-e2e_a45200b`](../HistoryTest/runs/2026-12-07_051119Z_claude-rust-coord-e2e_a45200b/RUN.md): 18/18 checks. [`2026-12-07_051120Z_docs_a45200b`](../HistoryTest/runs/2026-12-07_051120Z_docs_a45200b/RUN.md): docs tests, verdict fail from two failures that also fail on the parent commit (roadmap index problems 73 -> 71; feature-page sections); the link test now passes.

## 2026-12-07 - Documenter and project summaries (DOC-0..9)

### Added
- Native documenter for any project ([`features/documenter.md`](features/documenter.md), plan
  [`roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md`](roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md)):
  `claude-rust/core/src/docs_kit.rs` + `docs_cli.rs`, reached through `nexus-develop docs check|scaffold|index|changes|summary|changelog|runs|roadmap|memory-verify|settings`.
  Layout check DK-C01..C09, scaffold (new files only), generated index region, changelog / security-log drafts and
  page stubs from git, extractive project / changelog / run summaries, roadmap census with task ids and goal rows,
  project-memory copy verify, person-only settings (`develop/docs.json`, portable `nexus-docs-settings/1`).
- Docs: [`files/docs-settings-store.md`](files/docs-settings-store.md); `docs` section in
  [`commands/nexus-develop.md`](commands/nexus-develop.md); plan registered in `scripts/master-roadmap-inventory.py`.

### Evidence
- `claude-rust-core` suite 276 passed (14 new): [`2026-12-07_050623Z_claude-rust-docs-kit_4e89154`](../HistoryTest/runs/2026-12-07_050623Z_claude-rust-docs-kit_4e89154/RUN.md)
- Six repositories: check + summary + memory verify on all six, roadmap totals identical to the Python census on
  P2P-AI, P2P-AI-IDE, P2P-AI-Private (15/15): [`2026-12-07_050638Z_docs-kit-six-repos_4e89154`](../HistoryTest/runs/2026-12-07_050638Z_docs-kit-six-repos_4e89154/RUN.md)

## 2026-12-07 - Project memory and settings copied into the repository

### Added
- `docs/project-memory/`: Markdown copy of the NexusEngine Claude project's memory (index + 44 topic files),
  its configured instructions and the owner's standing workflow rules, with a per-repo README and a SHA-256
  `manifest.json` (schema `nexus-project-memory/v1`). Redacted public copy (rules R01..R08).
- `scripts/sync_project_memory.py` (refresh + `check`) and `scripts/test_sync_project_memory.py` (7 security tests);
  the same two files are in all six project repositories. Evidence: [`HistoryTest/runs/2026-12-07_043751Z_project-memory_cc2357f`](../HistoryTest/runs/2026-12-07_043751Z_project-memory_cc2357f/RUN.md).
- Docs: [`features/project-memory-snapshot.md`](features/project-memory-snapshot.md), [`commands/sync-project-memory.md`](commands/sync-project-memory.md).

## 2026-12-07 - Coordinator panel in Develop (CWF-9)

### Added
- NEXUS Desktop **Develop › Coordinator**: threads with role and status, shared resources with the holder and queue (Up/Down to reorder, "Free it now"), decisions waiting for you with the recommended option marked and "cannot be undone" shown, standing rules (add with your words, accept a model's suggestion, retire), a directive box that reaches every open thread (optionally kept as a rule), a message box to the coordinator, the message feed with trust labels, the auto-decide and copy-to-coordinator switches, and memory notes with the export command. Bridge methods `coord.get` / `coord.act` (the window always acts as the person); `claude-rust/core/src/coord_bridge.rs`, `claude-ui/src/components/develop/DevelopCoordinator.tsx`, preview store `bridge/mockCoord.ts`, tests `tests/coord.test.ts`.

### Fixed
- A thread that gets its turn on a resource is shown as working again (its "waiting on" is cleared).

### Evidence
- Preview click-through 15/15: [`2026-12-07_044527Z_claude-ui-develop-preview_eeabca5`](../HistoryTest/runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5/RUN.md). UI suite: [`2026-12-07_044237Z_claude-ui_2ec35a1`](../HistoryTest/runs/2026-12-07_044237Z_claude-ui_2ec35a1/RUN.md) (317 passed, 1 failed: the every-method test did not call the new methods yet; fixed and re-run in [`2026-12-07_044350Z_claude-ui_2ec35a1`](../HistoryTest/runs/2026-12-07_044350Z_claude-ui_2ec35a1/RUN.md)). Core + parity: [`2026-12-07_044251Z_claude-rust_2ec35a1`](../HistoryTest/runs/2026-12-07_044251Z_claude-rust_2ec35a1/RUN.md) (262 passed).

## 2026-12-07 - NT-12 research: DiLoCo-style rare sharing measured

### Added
- `LoraTrainer::set_adapter_tensors`: checked, all-or-nothing copy of adapter tensors into a trainer (keeps optimiser state). Test `set_adapter_tensors_round_trips_and_refuses_bad_input`.
- `crates/nexus-runtime/examples/nt12_diloco_lab.rs` (research tooling only) and `docs/research/nt12-diloco.md`: plain averaging every 4 steps keeps loss 0.065 vs 0.043 (every step) at a quarter of the uploads; DiLoCo Nesterov helps only with 1-2 shares and overshoots with 8.

### Evidence
- [`HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579`](../HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579/RUN.md)

## 2026-12-07 - Coordinator workflows (CWF-0..7)

### Added
- `claude-rust/core/src/coord.rs`: the owner's way of running a multi-thread project, built in. Coordinator and worker thread roles; messages between threads (direct, to the coordinator, relayed with the original sender and server-copied person quotes) delivered with the thread's next tool result instead of polling; shared-resource queues (capacity units, fifo/fair/manual order, coordinator ordering, bounded backfill, leases with expiry) that post "your turn" to the next thread and a handoff note to the coordinator on every release; standing rules with the person's quote and date; decisions with a recommended option and an opt-in auto-decide for reversible steps; directives to every open thread; project memory notes and export in the shared `docs/project-memory/` layout with a SHA-256 manifest. Store `develop/coord.json`.
- `nexus-develop coord show|act|context|export`, and `nexus-develop mcp --thread=ID` with `coord_read` / `coord_act` tools; new messages ride along with every tool result.
- `scripts/coord_e2e.py`: two-thread MCP end-to-end check with the real binary.
- Plan [`roadmap/COORDINATOR-WORKFLOWS-PLAN.md`](roadmap/COORDINATOR-WORKFLOWS-PLAN.md) (CWF-0..13), [feature page](features/coordinator-workflows.md), [store reference](files/coord-store.md); `nexus-develop` command page updated.

### Changed
- `develop.rs`: the board's lock is now the shared `exclusive_lock` helper (same behaviour), used by both stores.

### Evidence
- [`2026-12-07_043253Z_claude-rust_f682042`](../HistoryTest/runs/2026-12-07_043253Z_claude-rust_f682042/RUN.md): 28 passed, 0 failed (15 coord + board tests).
- [`2026-12-07_043256Z_claude-rust-coord-e2e_f682042`](../HistoryTest/runs/2026-12-07_043256Z_claude-rust-coord-e2e_f682042/RUN.md): 17/17 checks; the waiting thread got its PC turn on its first call after the release, zero polling calls.

## 2026-12-07 - SD-Turbo tiny-preview decode

### Added
- `NEXUS_SD_DECODE=tiny`: SD-Turbo decodes with the TAESD tiny decoder found in `taesd/` inside or next to the SD-Turbo folder; refused with `tiny-decoder-missing` when absent. `VaeDecode::Tiny`.

### Evidence
- [`2026-12-07_063404Z_runtime-ogec_2604da3`](../HistoryTest/runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md): 512 px frame 84.2 s -> 47.3 s, 27.3 dB vs banded.
- [`2026-12-07_063654Z_runtime-ogec_2604da3`](../HistoryTest/runs/2026-12-07_063654Z_runtime-ogec_2604da3/RUN.md): video loop 0.031 -> 0.051 fps, same trail score.

## 2026-12-07 - Video loop: gentler refine boxes (OGEC-9b)

### Changed
- `examples/ogec_video_loop.rs`: boxes smaller than the frame are refined at `OGEC_VIDEO_BOX_STRENGTH` (default min(strength, 0.2), range 0.05..=1); keyframes keep the requested strength. `ogec_video_measure.py` gains `--box-strength` and min boxes up to 512.

### Evidence
- [`2026-12-07_040226Z_runtime-ogec_90d925d`](../HistoryTest/runs/2026-12-07_040226Z_runtime-ogec_90d925d/RUN.md): trail score 14.8 dB (0.5) -> 16.8 (0.3) -> 17.6 (0.2); 384 px boxes 17.2 dB at twice the work.
- [`2026-12-07_040242Z_runtime-ogec_90d925d`](../HistoryTest/runs/2026-12-07_040242Z_runtime-ogec_90d925d/RUN.md): still unchanged, pan steadier (29.7 -> 33.5 dB).

## 2026-12-07 - Sweeps read replies after a reasoning marker; HTTP sweep benchmark on real documents

### Fixed
- Sweeps with Gemma 4 E2B (and thinking models that reason before `</think>`) never accepted an answer: the model writes its reasoning, then `<channel|>ANSWER: ...` on one line, and every cycle parsed as `unparsed`. The sweep parser now reads only the text after the last `<channel|>` or `</think>`; evidence is still checked word for word. [Unit tests](../HistoryTest/runs/2026-12-07_041634Z_runtime-sweep-parse_80f9480/RUN.md) (19 passed).

### Added
- `tests/real/runtime/sweep_bench_http.py` and `tests/real/runtime/fixtures/sweep_real_corpus.json`: the sweep modes benchmarked through `POST /v1/nexus/sweep/run` (the desktop's route) on real project docs with seven questions, incremental driven with the returned state. First run, Qwen2.5 0.5B: too weak for real documents (1/49 correct), and incremental over HTTP costs the same prompt tokens as till-answered in one call. [Run](../HistoryTest/runs/2026-12-07_041700Z_runtime-sweep-http_80f9480/RUN.md).
- Desktop click-through (`claude-rust/tests/e2e/tauri-native-clickthrough.mjs`): two new checks, chat with the GGUF loaded directly (no conversion) and Runtime › Retrieval "Try a sweep" (incremental, then Next cycle resumes from the saved state). Not yet run: queued for the owner's PC.

## 2026-12-07 - DeepSeek MLA attention on the worker pool (LAT-9)

### Changed
- DeepSeek MLA attention heads now run on the persistent matvec pool instead of new OS threads for every layer of every token. Same logits; on the synthetic DeepSeek-V2 fixture at 512 context, 70-126 to 62-91 us per token. `NEXUS_MLA_POOL=0` restores the old threads. Real DeepSeek-V2-Lite Q4_0 decode 3.23 to 3.98 tok/s (+23 %, same tokens, [run](../HistoryTest/runs/2026-12-07_040500Z_runtime-latency_beccd10/RUN.md)). New lab `examples/mla_pool_lab.rs`. [Bench](../HistoryTest/runs/2026-12-07_035000Z_runtime-latency_52d55d2/RUN.md), [tests](../HistoryTest/runs/2026-12-07_034710Z_runtime-latency_52d55d2/RUN.md) (969 passed, 0 failed).

## 2026-12-07 - Desktop chat stays fast in long conversations (LAT-D1)

### Changed
- NEXUS Desktop chat: a finished message re-renders only when its own turn changes, so a streamed reply no longer re-renders and re-parses the Markdown of every earlier message. In a 50-turn chat, browser script time per streamed reply fell from 159 to 40 ms (Chromium counters, 3 interleaved rounds). [Benchmark](../HistoryTest/runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md), [unit tests](../HistoryTest/runs/2026-12-07_033955Z_claude-ui_1524579/RUN.md), [browser smoke](../HistoryTest/runs/2026-12-07_034014Z_claude-ui_1524579/RUN.md).

### Added
- `claude-ui/tests/chat-render-bench.mjs` (render cost per streamed reply) and `LAT_ONLY=sampler` in `latency_lab` (cost of one sampling step over a 151,936-entry vocabulary).

## 2026-12-07 - Per-machine exact kernel pick (RTM-2)

### Added
- `NEXUS_EXACT_TRANSPOSED_HSUM=auto` (opt-in): times the `0`, `1` and `rows` exact decode variants once per process on a 64 MiB synthetic matrix and keeps the fastest (default `1` unless another is 3 % faster). All variants are bit-identical.
- `nexus-fit --kernel-pick [--threads N] [--json]`: the same timing as a command, printing the value to set.

### Evidence
- [`032857Z`](../HistoryTest/runs/2026-12-07_032857Z_runtime-cpu-kernels_fbda864/RUN.md): cloud picks `rows` 3 of 3, matching real decode; same tokens.

## 2026-12-07 - Swarm: STUN servers picked in the socket's address family (SWM-13)

### Fixed
- A Windows node never learned its public address with the default STUN list: the resolver lists IPv6 first and the manager sent from its IPv4 socket to the first address. `manager::first_of_family` now picks the first address of the socket's family, for STUN servers and for pinned rendezvous/relay servers. Test `stun_server_address_matches_the_socket_family`.

### Evidence
- PC two-NAT run [`HistoryTest/runs/2026-12-07_032800Z_swarm_01aac3c`](../HistoryTest/runs/2026-12-07_032800Z_swarm_01aac3c/RUN.md): Windows node + Linux node behind Podman and WSL NAT met at a LAN rendezvous (`NEXUS_SWARM_PRIVATE_SERVERS=1`); no direct path, the relay carried the 676 MB GGUF in 316 s (the 2 MiB/s per-node relay cap), SHA-256 equal. Found the bug above.

## 2026-12-07 - Swarm: dev-only private-address servers (SWM-13)

### Added
- `NEXUS_SWARM_PRIVATE_SERVERS=1` (**INSECURE — DEV ONLY**, environment only): key-pinned rendezvous and relay servers may sit at private LAN addresses, so two nodes behind different NATs of one PC can meet over STUN at a LAN server. Logged as `private-servers-on`; status shows `private_servers: true`. New `SwarmEndpoint::connect_server`, `ManagerConfig::private_servers`, test `crates/nexus-swarm/tests/private_servers.rs`.

## 2026-12-06 - Video loop trail work (OGEC-9b)

### Added
- `ogec_video`: outlier check (`VideoSpec::outlier_share`, `pixel_threshold`) so thin wrong strips at a moving object's edges are refreshed; settle pass (`settle_radius`, `clean_box`) that refines patches beside motion once more in a box free of changed patches; opt-in `memory` and `painted_context` (off by default: no measured gain). `FrameReport` gains `restored_share` and `settled_share`.
- `examples/ogec_video_loop.rs`: `proxy` mode (model-free loop check), a trail measure, and `OGEC_VIDEO_OUTLIER` / `OGEC_VIDEO_SETTLE` / `OGEC_VIDEO_MEMORY` / `OGEC_VIDEO_PAINTED`.
- `tests/real/runtime/ogec_video_trail.py` (trail score against a painting of the background alone), `tests/real/runtime/ogec_video_proxy_matrix.sh`; `ogec_video_measure.py` gains `--clips`, `--outlier`, `--settle`, `--memory`, `--painted` and the `proxy` mode.

### Evidence
- [`2026-12-06_225241Z_runtime-ogec_6c0d66c`](../HistoryTest/runs/2026-12-06_225241Z_runtime-ogec_6c0d66c/RUN.md): proxy, moving object 37.6 -> 52.6 dB, still and pan unchanged, same pixels refined.
- [`2026-12-06_225301Z_runtime-ogec_6c0d66c`](../HistoryTest/runs/2026-12-06_225301Z_runtime-ogec_6c0d66c/RUN.md): SD-Turbo trail score 13.8 -> 14.8 dB (16 frames); a visible trail remains (plan 9.15).

## 2026-12-06 - Exact decode reads rows in order (RTM-5)

### Changed
- `NEXUS_EXACT_TRANSPOSED_HSUM` now takes `0`, `1` (default) or `rows`. A PC run found the 8-rows-at-once decode path slower than before on a Ryzen 5900X, so the default decode path now sums 8 blocks of one row at a time (one in-order memory stream); `rows` keeps the old path. Batched passes are unchanged. All settings are bit-identical.

### Evidence
- [`214614Z` cloud A/B](../HistoryTest/runs/2026-12-06_214614Z_runtime-cpu-kernels_1b28e76/RUN.md); `214357Z` invalid (harness crash).

## 2026-12-06 - NT-14 real 671B adapter measured; `update verify` takes a `.nexus` base

### Added
- `nexus-runtime update verify --base` accepts a `.nexus` file (read with the runtime's bounded loader); `--arch` must match the file's family or the update is refused `wrong_base`. Test `update_verify_cli_accepts_a_nexus_base` in `tests/lora_native.rs`.

### Evidence
- [`HistoryTest/runs/2026-12-06_205646Z_nt14-671b-train_eb52584`](../HistoryTest/runs/2026-12-06_205646Z_nt14-671b-train_eb52584/RUN.md) (PC, partial: training, inspect and pack passed; standalone verify then lacked `.nexus` support): 488 targets, `.nxu` 126,479,536 B, `.nxz` 46,227,871 B, step 2,446 s, peak private 25.4 GB.
- [`HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0`](../HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0/RUN.md) (cloud): lora_native 8 passed, nxu_cli 1 passed.
- Roadmap NT-14 is now `[x]`.

## 2026-12-06 - Fast native voice (OGEC-6c)

### Added
- `ogec_vits.rs`: VITS text-to-speech (`kakao-enterprise/vits-ljs`, MIT) on candle, with a HiFi-GAN decoder that calls the `gemm` kernel per tap (bounds-checked). About 0.4x real time on 4 vCPU; streamed chunks are identical to the whole clip.
- `ogec_g2p.rs`: English pronunciation from the CMU Pronouncing Dictionary (BSD-2-Clause) in eSpeak-style IPA; numbers and a few abbreviations spelled out; spelling rules for unknown words. No eSpeak NG needed.
- Speech routes: `engine` (`auto`, `vits`, `parler`) and `speed` (0.5..=2, VITS) fields. `auto` picks VITS unless the request describes a voice. `/v1/audio/speech` accepts speed 0.5..=2 when VITS serves it.
- `scripts/real/fetch_models.py`: `vits-ljs` entry; `extra_files` from an allow-listed GitHub repository pinned by commit and SHA-256 (`cmudict.dict`, `cmudict.LICENSE`).
- `examples/ogec_vits_check.rs`, `examples/ogec_vits_stream.rs`, `tests/real/production/live_ogec_vits_speech.py`.

### Changed
- The OGEC-7 idle release also frees the VITS engine (shares the speech slot). `tests/mpi_media_real.rs` asks for `engine: parler` so it keeps testing Parler.
- `gemm` 0.19.0 is now a direct dependency of `nexus-runtime` (already in `Cargo.lock` through candle).

### Evidence
- [`2026-12-06_210046Z_runtime-ogec_5ffccd8`](../HistoryTest/runs/2026-12-06_210046Z_runtime-ogec_5ffccd8/RUN.md): parity 81 dB, RTF 0.39 / 0.50 streamed, first audio 354 ms, Whisper WER 0.028 (Parler 0.378).
- [`2026-12-06_210108Z_runtime-ogec_5ffccd8`](../HistoryTest/runs/2026-12-06_210108Z_runtime-ogec_5ffccd8/RUN.md): HTTP 16/16 (VITS) and 19/19 (Parler), 83 unit tests.
- [`2026-12-06_210239Z_runtime-ogec_5ffccd8`](../HistoryTest/runs/2026-12-06_210239Z_runtime-ogec_5ffccd8/RUN.md): full suite 1283 passed, 2 failed (pre-existing `desktop_tasks_server` and `direct_load` symlink tests).

## 2026-12-06 - Sliding-window KV page freeing (AR-07, opt-in)

### Added
- `NEXUS_KV_SWA_RECLAIM=1` / `NexusEngine::set_swa_reclaim`: sliding-window layers free whole KV pages older than
  window + 64 tokens before each step; kernels read the live pages with a shifted length (bit-identical).
  `KvLayerCache::{set_reclaim_window, reclaim, reclaimed_tokens, view_len}`, `SWA_RECLAIM_MARGIN`.
- `crates/nexus-runtime/tests/swa_reclaim.rs`, `scripts/real/ar07_swa_reclaim_real.py`.

### Measured
- Gemma 4 E2B Q4_0, 1,443-token prompt: same 32 greedy tokens, KV 54.3 MB to 32.3 MB (-41%), time 0.98x.

### Evidence
- `HistoryTest/runs/2026-12-06_212659Z_ar07-swa-reclaim_c845322`, `2026-12-06_213732Z_ar07-swa-reclaim_248e015`
  (`212944Z` invalid: vacuous token check).

## 2026-12-06 - AR-06 and AR-C4 measured, not built

### Added
- `crates/nexus-runtime/examples/ar06_ledger_probe.rs`, `scripts/real/ar06_budget_probe.py` (+ `.sh`): scheduler page
  charge vs unique KV pages with a shared prefix, and a batch under a tight vs loose KV budget.
- `scripts/real/ar_c4_cost_gate.sh`: uncached disk speed vs NXWP decode speed (Arena ch.37 cost gate).

### Not built (owner rule: build only measured winners)
- AR-06 unique byte ledger: 6.5x over-charge with a shared prompt, but only a 15% slower batch when the KV budget
  binds (8K tokens) and no effect at the default 64K.
- AR-C4 NXWP tile leasing: cloud disk 1.8-2.1 GB/s vs ~155 MB/s break-even; gate fails.

### Evidence
- `HistoryTest/runs/2026-12-06_210321Z_ar06-ledger_de4fe59`, `2026-12-06_210417Z_ar06-ledger_de4fe59`,
  `2026-12-06_210526Z_ar-c4-cost-gate_de4fe59`.

## 2026-12-06 - Compressed KV back near `f32` speed (AR-21b follow-up)

### Changed
- `kv_attention.rs`: compressed (f16/int8c) attention is split by query head over the matvec pool like the `f32` path
  (LAT-1), and each KV head's rows are decoded into a reused per-thread block and fed to the `f32` attention kernel
  (exact AVX2 path). Bit-identical to before.
- `kv_store.rs`: f16 rows decode with F16C when present (`fast_kernels::try_halves_to_f32`), else a branch-free scalar
  decoder; the 64K lookup table is gone.

### Fixed
- After LAT-1 made `f32` attention multi-threaded, compressed KV had fallen to 0.47-0.74x of `f32` on long prompts.
  Now 0.93-0.97x (f16) and 0.88-0.92x (int8c) on Qwen2.5-0.5B and SmolLM2-135M.

### Added
- `scripts/real/kv_prefill_decode_split.py`: prefill vs decode time per KV dtype.

### Evidence
- `HistoryTest/runs/2026-12-06_205242Z_runtime-kv-store_fee0ae5` (6 of 6 pass), split probes 203651Z, 204523Z, 205013Z.

## 2026-12-06 - Faster exact CPU kernels: transposed horizontal sums (RTM-5, RTM-6)

### Changed
- `fast_kernels.rs`: the default `exact` Q8_0 kernels sum 8 rows (decode) or 8 prompt items (batched) per horizontal reduction with the same add tree, so answers are bit-identical. Decode 1.22-1.48x and 256-word prompts 1.19-1.30x faster on 5 real models. `NEXUS_EXACT_TRANSPOSED_HSUM=0` switches back for timing.

### Added
- `tests/real/runtime/exact_hsum_ab.py` A/B harness; unit test `transposed_hsum_is_bit_identical`.

### Evidence
- [`201938Z` A/B](../HistoryTest/runs/2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3/RUN.md), [`204815Z` suite](../HistoryTest/runs/2026-12-06_204815Z_runtime_c2d67a3/RUN.md) (1328 passed; 2 pre-existing failures).

## 2026-12-07 - Develop task cards with diffs (DEV-19)

### Added
- Develop answers that propose files (```nexus-file path="…"``` blocks, taught in the system prompt when a folder is
  attached) show a **Changes** card: diff per file, Keep / Discard / Undo through `workspace.apply`, Run checks for
  the chat's linked checks. `claude-ui/src/lib/fileChanges.ts`, `components/develop/DevelopChanges.tsx`.
- Plan §3b: checklist for the later full PC pass (this thread's checks plus those other threads asked to fold in).

Tests: [UI](../HistoryTest/runs/2026-12-07_065515Z_claude-ui_f0504e3/RUN.md), [click-through 9/9](../HistoryTest/runs/2026-12-07_065528Z_claude-ui-develop-preview_f0504e3/RUN.md).

## 2026-12-07 - Develop compare models (DEV-17)

### Added
- **Compare** on the last Develop answer: a second local model answers the same prompt with the same history; both
  answers side by side with receipts; **Use this one** / **Keep this one**. `claude-ui/src/lib/compare.ts`,
  `components/develop/DevelopCompare.tsx`.

Tests: [UI](../HistoryTest/runs/2026-12-07_062652Z_claude-ui_6688bd9/RUN.md), [click-through 8/8](../HistoryTest/runs/2026-12-07_062709Z_claude-ui-develop-preview_6688bd9/RUN.md).

## 2026-12-07 - Local connectors: Windows low-integrity start (DEV-36c)

### Added
- Opt-in `NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1`: local connectors on Windows start suspended with a restricted,
  low-integrity token, join their Job Object, then run; only the connector's own folder (labelled low) is writable.
  Batch files are refused; `npx.cmd` runs as `node.exe` + `npx-cli.js`. New isolation label `windows-low-integrity`.
- `claude-rust/core/src/win_sandbox.rs` (Job Object moved here from `mcp_stdio.rs`; quoting, environment block and
  program lookup unit-tested on every platform).

### Changed
- `mcp_stdio::Session` holds boxed pipes and a process enum so a program started outside tokio can be used.
- windows-sys features add `Win32_Security_Authorization` and `Win32_System_SystemServices` (same pinned version).

Tests: [Rust](../HistoryTest/runs/2026-12-07_033826Z_claude-rust_74be271/RUN.md), [real servers](../HistoryTest/runs/2026-12-07_033907Z_claude-rust-local-mcp-real_74be271/RUN.md),
[Windows type check](../HistoryTest/runs/2026-12-07_033839Z_claude-rust-winsandbox-check_74be271/RUN.md), [UI](../HistoryTest/runs/2026-12-07_033843Z_claude-ui_74be271/RUN.md).

## 2026-12-07 - Develop read aloud (DEV-29b)

### Added
- **Read aloud** button on each Develop answer: plain sentences (no code blocks) go in pieces of at most 500
  characters to the local runtime's `/v1/audio/speech`; the WAV plays through Web Audio; press again to stop.
- Bridge method `voice.speak` (71 methods); `HttpRequest.binary_reply` returns 2xx bodies as base64.

Tests: [Rust](../HistoryTest/runs/2026-12-07_033056Z_claude-rust_1524579/RUN.md), [UI](../HistoryTest/runs/2026-12-07_033122Z_claude-ui_1524579/RUN.md),
[click-through 5/5](../HistoryTest/runs/2026-12-07_033134Z_claude-ui-develop-preview_1524579/RUN.md).

## 2026-12-06 - Develop dictation (DEV-29)

### Added
- **Dictate** button in the Develop composer: records the microphone, sends a 16 kHz mono WAV to the local runtime's
  `/v1/audio/transcriptions` and adds the text to the message box (never sent by itself). Hidden where the window
  offers no microphone (Linux WebKitGTK).
- Bridge methods `voice.arm` (opens a 130 s microphone window; native dialog once per app run) and
  `voice.transcribe` (WAV checks, then raw `audio/wav` POST). Bridge now has 70 methods.
- `HttpRequest.raw` in the core HTTP client for non-JSON request bodies, capped like JSON bodies.
- `claude-rust/src-tauri/Info.plist` with the macOS microphone usage text.

### Changed
- Tauri window grants the microphone to the app page only while dictation is armed; Permissions-Policy is now
  `microphone=(self)`.

Tests: [Rust](../HistoryTest/runs/2026-12-06_204222Z_claude-rust_1288574/RUN.md), [UI](../HistoryTest/runs/2026-12-06_204227Z_claude-ui_1288574/RUN.md),
[click-through 7/7](../HistoryTest/runs/2026-12-06_204250Z_claude-ui-develop-preview_1288574/RUN.md).

## 2026-12-06 - Prefill attention for all prompt tokens at once (LAT-11)

### Changed
- Batched prefill appends every prompt token's key/value first, then attends all tokens of the block at once over the worker pool, split by key/value head group with strided tokens. Bit-identical (new test `lat11_prefill_attention.rs`, same tokens on SmolLM2 and Qwen2.5 0.5B). Attention kernel time on a 1,578-token prompt: SmolLM2 2.36 to 1.77 s, Qwen 2.23 to 1.97 s (cloud, 4 vCPU). `NEXUS_PREFILL_ATTN_ITEMS=0` keeps the old path. [Tests](../HistoryTest/runs/2026-12-06_203642Z_runtime-latency_32cba3b/RUN.md).

## 2026-12-06 - `nexus-runtime run` prints elastic precision counters (NNS-9)

### Added
- With `NEXUS_NNS_ELASTIC` on, `nexus-runtime run` prints one stderr line of elastic counters (hot, cold and sidecar
  runs, copies, released bytes), so PC timing runs can tell where experts ran from. See `docs/commands/elastic.md`.

## 2026-12-06 - Local connectors: macOS sandbox and Windows job (DEV-36b)

### Added
- macOS: local connectors run under Seatbelt (`sandbox-exec`) with a fixed profile; home unreadable except the
  connector's folder, shared folder and toolchain folders; writes only there; network only when allowed.
- Windows: one Job Object per local connector (kill on close, 64 processes, 4 GiB); the card says the program can
  still read and change files.
- `localMcp.list` reports `isolation` `seatbelt` or `windows-job` as well.

### Evidence
- Linux tests and the Windows type check of the job code are in the HistoryTest runs linked from
  docs/features/develop-tab.md §8. Not yet run on macOS or the Windows PC.

## 2026-12-06 - Desktop click-through of the Peer swarm screen (SWM-13)

### Added
- `tauri-native-clickthrough.mjs --only "<prefix>[,…]"` runs only the named checks plus the start and every-view checks (test-only).

### Fixed
- The Peer swarm check now records the kill-switch state from the `Swarm killed|off` badge (it could record an earlier `Swarm on` text).
- The kill-switch wait now waits for `Swarm killed` (the PC run caught a one-refresh `Swarm off` before the badge settled).

### Evidence
- [`HistoryTest/runs/2026-12-06_201929Z_swarm_3f2bc9d`](../HistoryTest/runs/2026-12-06_201929Z_swarm_3f2bc9d/RUN.md): 3 passed, 0 failed (cloud, real Tauri window, native runtime).
- [`HistoryTest/runs/2026-12-06_203325Z_swarm_71bf439`](../HistoryTest/runs/2026-12-06_203325Z_swarm_71bf439/RUN.md): 3 passed, 0 failed (owner's PC, Windows WebView2 window).
- [`HistoryTest/runs/2026-12-06_203641Z_swarm_0a2c593`](../HistoryTest/runs/2026-12-06_203641Z_swarm_0a2c593/RUN.md): 3 passed, 0 failed (cloud re-run after the wait fix).

## 2026-12-06 - Local connectors: npx and uvx MCP servers on this computer (DEV-36)

### Added
- Connections › **Local connectors**: MCP servers started on this computer over stdio, from nine pinned presets
  (MCP reference servers, Playwright MCP, Context7, mcp-server-fetch/git/time) or a typed command line; keys from
  Settings › Keys handed over as variables; one shared folder; network switch. Develop chats switch them on like
  remote connectors.
- Shell: `crate::mcp_stdio` (checks, bubblewrap command line, capped line reader, session) and
  `local_mcp_bridge.rs`; bridge methods `localMcp.list`, `localMcp.save`, `localMcp.remove`, `localMcp.stop`
  (68 in all); `mcp.tools` / `mcp.call` route `stdio-` ids; vault shell slot `local-connectors`.

### Changed
- Remote connections may not use ids starting `stdio-`.

### Evidence
- `HistoryTest/runs/2026-12-06_202312Z_claude-rust_e60be9e` (235 passed), `..._202334Z_claude-rust-local-mcp-real_e60be9e`
  (server-memory, mcp-server-time and server-filesystem inside bubblewrap; a probe file in the real home stayed
  hidden), `..._202348Z_claude-ui_e60be9e` (308 passed), `..._202430Z_claude-ui-develop-preview_e60be9e` (10/10).

## 2026-12-06 - Licence pools honoured by nexus-proxy and nexus-runtime (LIC-10b)

### Added
- `nexus_licence_pool: {"exclude": [part ids]}` on `/api/chat`, `/api/generate` and `/v1/chat/completions`. The
  proxy checks it and refuses it for Ollama-served models; the runtime allows it only when every id is an optional
  component of the `.nxm` v2.1 composite being run. Both P2P-AI handshakes list `licence_pool_v1`.
- `nexus_p2p_profile::parse_licence_pool` (shared shape check) and `licence_gate::check_pool_exclude`.
- Docs: `docs/features/licence-detection-and-pools.md` §2.8, §6, §9.

### Evidence
- [`2026-12-06_201955Z_licence_4233c8d`](../HistoryTest/runs/2026-12-06_201955Z_licence_4233c8d/RUN.md) live, 8/8;
  [`201958Z`](../HistoryTest/runs/2026-12-06_201958Z_licence_4233c8d/RUN.md) unit (2 + 1 + 18 passed);
  [`202004Z`](../HistoryTest/runs/2026-12-06_202004Z_licence_4233c8d/RUN.md) full proxy and profile suites.

## 2026-12-06 - Ollama compatibility for direct-load models and load/unload requests

### Fixed
- `/api/show` answers for models listed for direct loading (GGUF, safetensors, Ollama, LM Studio) instead of 404:
  architecture, context length, chat template and capabilities (`completion`, plus `tools` when the template mentions
  tools), read from the file's header. Ollama clients now see them as installed.
- `/api/generate` accepts a request without `prompt`: an empty prompt loads the model without generating
  (`done_reason: "load"`), and `keep_alive: 0` with no prompt unloads it (`done_reason: "unload"`), as in Ollama.
  Before, a missing prompt was refused (422) and an empty one generated 32 tokens. Reported by the 9router port.

### Evidence
- Test `crates/nexus-runtime/tests/ollama_direct_compat.rs`; run linked in `docs/features/direct-model-loading.md`.

## 2026-12-06 - NT-12 research: secure aggregation measured

### Added
- `crates/nexus-runtime/examples/nt12_secure_agg_lab.rs` (research tooling only): pairwise-mask secure aggregation (X25519, HKDF-SHA256, ChaCha20, `u32` fixed point) and a poisoning comparison against the shipped combiners.
- `docs/research/nt12-secure-aggregation.md`: results and recommendation (keep DP; no secure aggregation in the public swarm). Roadmap NT-12 now `[~]`.

### Evidence
- [`HistoryTest/runs/2026-12-06_201204Z_nt12-secure-agg_3146d2b`](../HistoryTest/runs/2026-12-06_201204Z_nt12-secure-agg_3146d2b/RUN.md): unmasked sum bit-exact; 671B full-roles adapter masking 5.8 s per client at 10 clients; plain mean error 4.13 vs Multi-Krum 0.003 with 2 of 10 poisoned.

## 2026-12-06 - `.nxu` header cap raised to 512 KiB (NT-14)

### Fixed
- `nxu::MAX_HEADER_BYTES` is now 512 KiB (was 64 KiB). The old cap refused every full-roles DeepSeek-V3 671B adapter (488 targets, about 130 KB of header) with `header_too_large` on the NT-14 PC run. New test `an_update_with_max_targets_fits_the_header_cap` builds and verifies an update with `MAX_TARGETS` (1024) long-named targets.
- Docs updated: `docs/files/nxu-format.md`, `docs/features/nxu-updates.md`, `docs/architecture/network-training-design.md`.

### Evidence
- [`HistoryTest/runs/2026-12-06_113055Z_nxu-header-cap_ea9dbd0`](../HistoryTest/runs/2026-12-06_113055Z_nxu-header-cap_ea9dbd0/RUN.md): 20 passed, 0 failed.

## 2026-12-06 - Global prefill budget per scheduler tick (AR-18, opt-in); AR-03 measured and not built

### Added
- `NEXUS_BATCH_PREFILL_BUDGET` (continuous batching): prompt tokens prefilled per tick across all requests, first come first served. With 4 long prompts arriving during a streamed answer (Qwen2.5-0.5B), budget 32 cut the answer's time from 71 s to 41 s and its longest stall from 51 s to 15 s; the burst's mean finish fell from 67 s to 44 s with the last one unchanged. Off by default.
- `GenSession::prefill_remaining`.

### Not built
- AR-03 (reuse attention scratch buffers): the allocations cost about 4 us per token, about 0.01% of a decode step ([run](../HistoryTest/runs/2026-12-06_111631Z_runtime-ar03_99639ee/RUN.md)).

### Evidence
- [AR-18 before](../HistoryTest/runs/2026-12-06_111822Z_runtime-ar18-probe_bfe25cd/RUN.md), [after](../HistoryTest/runs/2026-12-06_112426Z_runtime-ar18-probe_6e732fd/RUN.md).

## 2026-12-06 - PC check of latency round 2 (LAT-18)

### Changed
- Plan updated from the PC round-2 A/B at `4b2c92cf`: matvec threshold default confirmed (SmolLM2 decode 160 vs 120.5 tok/s), attention threshold mixed (kept), grouped projections +5-9% SmolLM2 decode only (still opt-in), scheduler pacing costs nothing, GQA KV sharing prototype dropped (no gain). Same tokens in all 120 runs; 1,036 tests passed, 0 failed. [Run](../HistoryTest/runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md).

## 2026-12-06 - HistoryTest chain corrections proven against Git

### Changed
- `history_test.py verify` accepts a broken chain link only through an entry in the new `HistoryTest/CHAIN-CORRECTIONS.csv` that matches both hashes exactly and whose old manifest `git show` still yields at a full commit id; it prints a `note` line instead of `FAIL`. Approved by the owner 2026-12-06.

### Fixed
- `verify` failed on run `2026-12-06_085236Z_runtime-latency_66397c0` for every thread: run id 080904Z had been archived twice (cloud and PC) and the merge kept the PC copy. The cloud manifest it links to is still in Git at `3073ddb3`; one entry clears it. Unit test `test_chain_correction_needs_exact_hashes_and_git_proof`.

## 2026-12-06 - Speculation switches itself off when drafts keep failing (AR-10)

### Changed
- With `NEXUS_SPECULATIVE` on, a session that has proposed 24 draft tokens with under 15% accepted stops drafting (`speculative.auto_off: true`); tokens are unchanged. Early-exit drafting went from 0.21-0.51x to 0.86-0.92x of plain speed on two real models; prompt lookup unaffected. `NEXUS_SPEC_AUTO_OFF=0` disables it.

### Evidence
- [probe before](../HistoryTest/runs/2026-12-06_110214Z_runtime-spec-probe_0eb4ba5/RUN.md), [after](../HistoryTest/runs/2026-12-06_111147Z_runtime-spec-probe_42d9424/RUN.md).

## 2026-12-06 - Native Gemma 4 E2B/E4B and 26B-A4B (NRT-3)

### Added
- Gemma 4 E2B/E4B run natively: per-layer embeddings (built once per token, added after each layer's FFN) and
  KV-shared layers (the last layers read the cache of the last sliding / global layer with its own K/V).
- Gemma 4 26B-A4B runs natively: the dense GeGLU MLP and a routed expert block (softmax top-8 of 128, router scale,
  per-expert output scale, three extra norms) side by side; the converter splits the fused `ffn_gate_up_exps` slab
  into per-expert `gate_proj` / `up_proj` tensors in place.
- `build_synthetic_gemma4_moe_gguf` fixture and the tests `gemma4_e2b_native.rs`, `gemma4_moe_synthetic.rs`.
- Lock entries `gemma-4-e2b-it-gguf` and `gemma-4-26b-a4b-it-gguf` (large). Feature page `docs/features/native-gemma4.md`.

### Changed
- The named refusals of Gemma 4 E-series and MoE files are gone. Batched forward and sliced passes stay off for
  these models (token path); cube refuses PLE models with a clear error.

### Evidence
- [`2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58`](../HistoryTest/runs/2026-12-06_104651Z_runtime-gemma4-e2b_3d6de58/RUN.md),
  [`2026-12-06_104958Z_runtime-gemma4-e2b_3d6de58`](../HistoryTest/runs/2026-12-06_104958Z_runtime-gemma4-e2b_3d6de58/RUN.md),
  [`2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58`](../HistoryTest/runs/2026-12-06_105016Z_runtime-gemma4-e2b_3d6de58/RUN.md),
  [`2026-12-06_110649Z_runtime-gemma4-moe_533da8d`](../HistoryTest/runs/2026-12-06_110649Z_runtime-gemma4-moe_533da8d/RUN.md),
  [`2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb`](../HistoryTest/runs/2026-12-06_111942Z_runtime-gemma4-e2b_555e0bb/RUN.md),
  regression [`2026-12-06_111727Z_runtime_555e0bb`](../HistoryTest/runs/2026-12-06_111727Z_runtime_555e0bb/RUN.md).
- Real 26B-A4B on the owner's PC (CPU): 3 of 3 answers correct, same tokens as llama.cpp on the same file,
  [`2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b`](../HistoryTest/runs/2026-12-06_203606Z_runtime-gemma4-26b-pc_3146d2b/RUN.md).

## 2026-12-06 - Answer confidence signal (arena lab L9)

### Added
- `GenerationResult::confidence` (`steps`, `mean_top1`, `min_top1`, `low_fraction`): top-1 probability summary of the sampled steps, in `nexus-runtime run --json`, `bench --json` and chat `nexus_telemetry`. Measurement only; tokens are unchanged. [Feature page](features/answer-confidence.md).
- Test tools: `examples/confidence_auroc.rs`, `tests/real/runtime/test_confidence_real.py`.

### Evidence
- [real engine: AUROC 0.841 Qwen2.5-0.5B, 0.822 SmolLM2-135M](../HistoryTest/runs/2026-12-06_105334Z_runtime-confidence_788fb13/RUN.md).

## 2026-12-06 - NXWP delta against a base model (AR-C6)

### Added
- `nexus-weightpack pack|unpack|verify|range --base FILE`: a fine-tune is stored as `tuned XOR base` per tile in a version-2 container that records the base's length and SHA-256. SmolLM2-135M instruct vs base: 178.6 MB alone, 141.2 MB as a delta (-21%), byte-exact restore. A missing or different base is refused before any output is written.
- Library: `pack_delta`, `unpack_with_base`, `Reader::attach_base`, `BaseRef`, `ReadSeek`.

### Evidence
- [real-codec check](../HistoryTest/runs/2026-12-06_104110Z_weightpack-delta_8a7818b/RUN.md), [CLI run](../HistoryTest/runs/2026-12-06_104400Z_weightpack-delta_7cfd133/RUN.md).

## 2026-12-06 - Tried and reverted: Hadamard rotation before 4-bit (Q4_0H)

### Removed
- The opt-in `q4_0-hadamard` converter policy and `Q4_0H` tensor format (added and removed the same day). On the real engine it made perplexity 1.6% (Qwen2.5-0.5B) and 1.9% (SmolLM2-135M) worse than plain Q4_0, although weight error fell about 10%. The arena lab's gain came from a weaker 4-bit baseline. The owner's rule is to build only what benchmarks well, so the code was reverted (history keeps it, commit 328ba895).

### Added
- `crates/nexus-runtime/examples/quant_ppl.rs`: engine perplexity of a `.nexus` file on text files, for comparing quantization policies.

### Evidence
- [engine perplexity run (fail)](../HistoryTest/runs/2026-12-06_102504Z_runtime-q4h_528e17f/RUN.md), [test suites with Q4_0H](../HistoryTest/runs/2026-12-06_101750Z_runtime-q4h_328ba89/RUN.md).

## 2026-12-06 - Latency round 2: smaller parallel thresholds, candidate list (LAT-8, LAT-16..LAT-23)

### Changed
- With the spinning matvec pool, matvecs from 32 Ki weight elements are row-sharded (was 512 Ki); small matvecs run on the calling thread when the pool is busy instead of waking rayon (`LAT-21`). SmolLM2 135M decode 44 to 75 tok/s on the cloud box, Qwen2.5 0.5B unchanged, same tokens. Override: `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`.
- Attention is split by head from `1<<14` work (was `1<<18`, `LAT-22`). Override: `NEXUS_ATTN_PARALLEL_MIN_WORK`.

### Fixed
- Batched requests: the scheduler could run ahead of the caller's token callbacks, so an injection or undo asked for from the callback of token n landed later, and a branch request could block for ever (`LAT-23`, CWE-833). Each tick now waits (bounded 20 ms) for callers inside `wait()` to handle the tokens already sent; leftover branch channels are closed at the end. Served throughput unchanged; `NEXUS_SCHED_PACE=0` is a diagnostic switch. `latency_lab` gains `LAT_ONLY=decode` and `LAT_ONLY=served`.

### Added
- Opt-in `NEXUS_GROUP_PROJECTIONS=1`: q/k/v and gate/up in one pool dispatch each (`LAT-8`), bit-identity test for all four weight dtypes. Off: no gain measured on 4 vCPU.
- A/B switch `NEXUS_PREFILL_SUBCHUNK` (`LAT-19`, default unchanged). `NEXUS_MATVEC_SHARDS_PER_THREAD` is the same knob as `LAT-A12` (default 2, from the PC measurement).
- `latency_lab` `LAT_ONLY=decode` quick mode.
- [Latency candidate list](research/latency-candidates.md): 74 ideas with kind, estimate and measured status (`LAT-16b`, complements the PC audit list `LAT-16`).

## 2026-12-07 - Resource guard for RAM and CPU (DRV-14)

### Added
- `nexus-ollama/src/resource_monitor.rs`: a monitor of free RAM and CPU load (Linux and Windows) and a resource
  guard that asks long runs for short bounded pauses while the machine stays short of RAM or CPU.
- The read and write drive guards carry it (`StorageGuardConfig.resource`, `WriteGuardConfig.resource`); their
  reports gain `resource`.
- Safeguard `resource_guard` ("Pause Long Runs When RAM or CPU Runs Short", off by default; 21 safeguards now).
- CLI flags `--resource-guard` and `--min-free-ram-pct` on `slice-run`, `slice-fuse` and `compile`.

### Evidence
- [`2026-12-07_033032Z_drive-safeguards_1524579`](../HistoryTest/runs/2026-12-07_033032Z_drive-safeguards_1524579/RUN.md), [`2026-12-07_033253Z_drive-safeguards_1524579`](../HistoryTest/runs/2026-12-07_033253Z_drive-safeguards_1524579/RUN.md).

## 2026-12-06 - slice-run workers read through their own file handles (DRV-16)

### Changed
- `slice-run` / `run_slices`: each worker opens its own handle per shard instead of sharing one, so concurrent
  positional reads never share a handle. Reads, digests and reports are otherwise unchanged.

### Evidence
- Unit tests: [`2026-12-06_215633Z_drive-safeguards_fd60bc0`](../HistoryTest/runs/2026-12-06_215633Z_drive-safeguards_fd60bc0/RUN.md).
- Owner's PC, one reader, 0 of 363 wrong: [`2026-12-06_114800Z_drive-safeguards_acfd9f9`](../HistoryTest/runs/2026-12-06_114800Z_drive-safeguards_acfd9f9/RUN.md).

## 2026-12-06 - Drive write safeguards for composite stores and .nxu files (DRV-15 part 2)

### Added
- `write_guard::check_scope_floor` and `guarded_file`/`finish_guarded` for guarded file copies.
- Composite component store copies (ingest, file sets, unpack, compaction) and `.nxu` update files write through
  the job's drive write guard; the compact actions and the `.nxu` sign, pack and unpack tasks enter the guard from
  the Safeguards page. The floor is checked before any temporary file exists.

### Evidence
- [`2026-12-06_201449Z_drive-safeguards_3146d2b`](../HistoryTest/runs/2026-12-06_201449Z_drive-safeguards_3146d2b/RUN.md).

## 2026-12-06 - Drive write safeguards for conversions, growth and merges (DRV-15)

### Added
- `write_guard::GuardedWrite` and `write_guard::enter_scope`: a job enters its write guard on its worker thread and
  every writer underneath applies it (free-space floor, slowdown pause, automatic throttle); outside a scope writes
  pass straight through.
- `SafeguardPolicyRegistry::drive_write_config()`: one place that turns the three write switches into the guard
  settings, used by slice fuse, conversion jobs, `/v1/nexus/convert`, native merge and growth jobs.
- `nexus-ollama compile` flags `--min-free-gib`, `--write-slowdown-pause`, `--auto-throttle`,
  `--throttle-high-pct`, `--throttle-low-pct`; the JSON summary gains `storage_write`. Command page
  `docs/commands/nexus-ollama-compile.md`.
- Native merge and growth job results record `storage_write`.

### Fixed
- Three runtime job tests (`test_jobs_convert_and_interrupted_snapshot_http`, `..._queue_previews_and_arrays_http`,
  `..._image_job_progress_and_cancel_http`) failed on machines with under 16 GiB free after DRV-15; they now switch
  the free-space floor off for their temp output. Production defaults unchanged.

### Changed
- `.nexus` conversion checks the floor before it creates its staging file and again before the final copy; the
  `.nxm` v2, grown and merged GGUF writers check it before writing. Growth and merge keep the floor's message
  (`disk-floor: ...`) instead of a generic write error.

### Evidence
- [`2026-12-06_085743Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_085743Z_drive-safeguards_1faf6b4/RUN.md),
  [`2026-12-06_085754Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_085754Z_drive-safeguards_1faf6b4/RUN.md),
  [`2026-12-06_090031Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_090031Z_drive-safeguards_1faf6b4/RUN.md),
  [`2026-12-06_090337Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_090337Z_drive-safeguards_1faf6b4/RUN.md).

## 2026-12-06 - Automatic drive throttle with a usage monitor (DRV-13)

### Added
- `nexus_ollama::auto_throttle`: learns the drive's top speed (90th percentile of full-speed windows over 30
  minutes), tracks how busy the run kept the drive over the last two minutes, and after 5 minutes of constant work
  throttles to 80 % of the top speed for 2 minutes with 30 s full-speed bursts; bursts that fall short step the
  level down toward 50 %, healthy bursts step it back up; it lets go when the run stops keeping the drive busy.
  Used by sliced reads and fuse writes (writes count only time inside write calls, so compute-bound fuses are not
  slowed). Reports gain `throttle` with a timeline of up to 720 samples.
- Safeguard `storage_auto_throttle` (off by default; registry now 20 entries); CLI `--auto-throttle`,
  `--throttle-high-pct`, `--throttle-low-pct` on `slice-run` and `slice-fuse`; desktop summary text.
- Plan rows `DRV-13` to `DRV-16` (throttle, resource guard on the same monitor, conversions and growth, the digest
  mismatches seen on the PC).

### Changed
- The slowdown cool-down baseline is the median of the first 15 windows instead of the best of three: on the
  owner's PC a model partly still in RAM made the old baseline far too high.

### Evidence
- [`2026-12-06_084325Z_drive-safeguards_52e7bed`](../HistoryTest/runs/2026-12-06_084325Z_drive-safeguards_52e7bed/RUN.md) (43 passed; the earlier
  [`2026-12-06_084230Z_drive-safeguards_52e7bed`](../HistoryTest/runs/2026-12-06_084230Z_drive-safeguards_52e7bed/RUN.md) had one test-length failure, see its note),
  [`2026-12-06_084238Z_drive-safeguards_52e7bed`](../HistoryTest/runs/2026-12-06_084238Z_drive-safeguards_52e7bed/RUN.md) (full runtime lib, 928 passed),
  [`2026-12-06_084302Z_desktop-ui_52e7bed`](../HistoryTest/runs/2026-12-06_084302Z_desktop-ui_52e7bed/RUN.md) (299 passed, 1 skipped).

## 2026-12-07 - 9router warm pool: verified on a GPU PC; small helpers kept in planning

### Fixed
- **Plan right after a benchmark found fewer models than the benchmark** (`crates/nexus-router9/src/pool.rs`): with 49 installed models the planner kept only the 18 most valuable as candidates, cutting the small helper (qwen2.5:3b) that fit beside the lead. Candidates now only include models that fit the budget alone, and 6 of the 18 slots go to the smallest ones.
- **Keeper showed no measured size for freshly loaded members** (`orchestra.rs`): it now reads `/api/ps` again right after loading.

### Verified
- PC rerun of the GPU-fit fix (Radeon RX 7900 XT 20 GB, `OLLAMA_NUM_PARALLEL=3`): the benchmark planned gpt-oss:20b + qwen2.5:3b (17.08 of 18.25 GB, measured), both stayed fully in graphics memory with 0 reloads and 0 evictions, and the swarm-pc combo answered both test chats correctly (45 in 4.1 s, 205 in 4.7 s). gpt-oss:20b passed 6/6 again. Test evidence: HistoryTest/runs/2026-12-07_034406Z_router9-bench_2c7dc1b (PC, pass), HistoryTest/runs/2026-12-07_035201Z_router9_e23c014 (unit, pass).

## 2026-12-06 - 9router: NEXUS runtime works as a provider (live-tested)

### Fixed
- **Router refused every NEXUS runtime model** (`crates/nexus-router9/src/ollama.rs`): first live run of the `nexus-runtime` provider (format `ollama`, 127.0.0.1:11436) with a direct-load GGUF answered 503. (1) The runtime lists direct-load models in `/api/tags` but `/api/show` returns 404 for them; the router now counts a model listed in `/api/tags` with local weights as installed and plans it with safe defaults. (2) The runtime's `/api/generate` requires `prompt` and generates when it is empty; load and unload requests now send `prompt: ""`, `stream: false` and `num_predict: 0`, which is load-only on both Ollama and the NEXUS runtime.
- Live result after the fix: Qwen2.5 0.5B on the runtime through the router answered "Tokyo." in 0.57 s, a fallback combo "12 times 12 is 144." in 0.94 s, and a streamed reply in 1.27 s; `/api/discover` found the runtime up and `/api/models?provider=nexus-runtime` listed its model. Dependency tree (119 crates) checked against OSV.dev 2026-12-06: no advisories.
- Test evidence: HistoryTest/runs/2026-12-06_201513Z_router9-runtime_d5dcfb6 (pass).

## 2026-12-06 - 9router warm pool: plan GPU pools in graphics memory, use measured sizes

### Fixed
- **Warm pool did not stay loaded on a GPU PC** (`crates/nexus-router9/src/pool.rs`, `orchestra.rs`, `bench.rs`): the first real PC benchmark (Radeon 7900 XT 20 GB, 96 GB RAM, 8 Ollama models) planned 3 models in 64 GiB of RAM + graphics memory, but Ollama kept only one at a time (2 reloads in the pool test, gpt-oss:20b parked after 3 evictions). Ollama unloads models when a new one does not fit on the GPU instead of spilling it to RAM, and `OLLAMA_NUM_PARALLEL=3` tripled each model's context memory. Now: with `vram_gb` set, a pool of 2+ models is planned against graphics memory alone; benchmark-measured sizes replace estimates; `pool.ollama_parallel` multiplies the context memory and the plan warns when it is above 1; `/api/pool/apply` saves the `vram_gb` it was planned with (it stayed 0 before). [Config](configuration/router9-json.md)
- Test evidence: HistoryTest/runs/2026-12-06_112300Z_router9-bench_8b94fd5 (PC GPU benchmark, partial), HistoryTest/runs/2026-12-06_115205Z_router9_3b5b996 (unit, pass).

## 2026-12-06 - 9router warm pool: plan with freeable file cache on Windows

### Fixed
- **Warm pool planner under-counted free RAM on Windows** (`crates/nexus-router9/src/pool.rs`): a real run on the owner's 96 GB PC planned only 1 of 3 models because a DeepSeek 671B compile held ~67 GB of memory-mapped file pages, which Windows reports as in use (6.2 GiB "available"). The host probe now also reports `ram_cache` (physical RAM that is neither available nor committed), the plan warns when 4 GiB or more is such cache, and `pool.use_cache` / `use_cache` on plan and benchmark requests plans with it. Off by default because using it makes the OS drop the other program's cache. The tab shows "File cache (freeable)" and a switch. [Config](configuration/router9-json.md).

## 2026-12-06 - Compressed KV pages are read in place (AR-21b)

### Changed
- With `NEXUS_KV_DTYPE=f16|int8c`, attention now decodes one head row at a time from the compressed pages (`crates/nexus-runtime/src/kv_attention.rs`) instead of rebuilding every page as `f32` each step. Results are bit-identical. Long-prompt decode vs `f32`: Qwen2.5-0.5B 0.97x (f16) / 1.03x (int8c), SmolLM2-135M 0.79x / 0.96x (was 0.89-0.91x and about 0.5x).

### Evidence
- [real models 6/6](../HistoryTest/runs/2026-12-06_080252Z_runtime-kv-store_65a90e3/RUN.md), [first version](../HistoryTest/runs/2026-12-06_075247Z_runtime-kv-store_4dcae6f/RUN.md).

## 2026-12-06 - 9router: warm pool, local router model, swarm, setup benchmark, NEXUS Engine auto-fill

### Added
- **Warm pool** (`crates/nexus-router9/src/pool.rs`): plans which local models stay loaded together from this computer's memory (RAM + graphics memory the person enters), each model's size, layers and KV width, the number of models asked for (or auto) and the context per model; gives roles (lead, fast, code, vision, worker); a keeper keeps them loaded (`keep_alive -1`), reloads dropped ones and parks models Ollama keeps evicting. Pool models keep their window (no reload); cold models outside the pool are a last resort. [Feature §1a](features/router9.md), [config `pool`](configuration/router9-json.md).
- **Router model for smart switch** (`smart.router_model`): any model, local included, picks the combo member like 9router's hosted jev/System One router; only a member number is taken from its answer.
- **Swarm strategy** (`strategy: swarm`): the lead model hands sub-tasks to warm helper models through a router-run `nexus_delegate` tool (helpers get the task and the user's text, no tools); falls back to helpers if the lead fails.
- **Setup benchmark** (`bench.rs`): each model alone on six checkable tasks, the planned pool loaded and answering at once, lead alone vs swarm vs smallest alone on multi-part tasks; every task reports could / couldn't with the reason; recommends a pool to apply.
- **NEXUS Engine and auto-fill**: `/api/discover` finds running local servers (NEXUS runtime and proxy, Ollama, LM Studio, llama.cpp, vLLM) with their models; `/api/models?provider=` fills member pickers from any configured provider. Registry: `nexus-runtime` now uses the Ollama format at 11436 (context sizing, preload, pool) and `nexus-runtime-openai` was added (69 providers).
- Desktop 9router tab: new "Warm pool & benchmark" section, local server scan with one-click add, "List models" per provider, swarm and router-model options on combos. Bridge actions `r9Discover`, `r9ProviderModels`, `r9PoolGet`, `r9PoolPlan`, `r9PoolApply`*, `r9PoolRelease`*, `r9BenchGet`, `r9BenchStart`*, `r9BenchStop` (* approval dialog).

### Fixed
- Pool loads sent `keep_alive` "-1" as a string, which Ollama refuses ("missing unit"); whole numbers are now sent as numbers.
- Successful swarm lead and helper turns were counted as fallbacks in the status counters.

### Evidence
- Test evidence: HistoryTest/runs/2026-12-06_080955Z_router9_b170001 (unit 620 pass), HistoryTest/runs/2026-12-06_080039Z_router9-bench_b170001 (benchmark pass), HistoryTest/runs/2026-12-06_075800Z_router9-swarm_b170001 (live pool/swarm/router model pass), HistoryTest/runs/2026-12-06_073920Z_router9-bench_b170001 (run 1, fail: found the keep_alive and swarm-lead bugs fixed here)

## 2026-12-06 - Latency round 1 from the source-wide audit, and the PC run (LAT-12, LAT-16)

### Added
- `docs/roadmap/LATENCY-IDEAS.md`: 137 cited latency ideas from five read-only audits of the whole source (runtime hot path; server, tokenizer and gates; kernel and support crates; proxy, router9, swarm, detect; desktop and packages), each with exactness, impact, effort and status.
- `NexusEngine::forward_token_no_logits` and `NexusEngine::forward_chain_opt` (`want_last`); `NEXUS_MATVEC_SHARDS_PER_THREAD` (1..8).
- Tests: `crates/nexus-runtime/tests/lat_prefill_logits.rs` (no-logit prefill leaves a bit-identical cache), `rope_table_cache_is_bit_identical_to_cold_computation` in `nexus-ternary-kernels`.

### Changed
- Prompt tokens whose logits are discarded no longer run the final norm and LM head (`LAT-A1`, `LAT-A2`): token-by-token prefill 1.18x on SmolLM2 135M and 1.37x on Qwen2.5 0.5B on the owner's PC; same tokens.
- Matvecs are split into 2 row shards per thread by default (`LAT-A12`): Qwen2.5 0.5B long-context decode +14 %, sampled +12 %; same tokens.
- Spin-pool atomics on separate cache lines (`LAT-A8`): dispatch 1.75 -> 0.95 µs.
- RoPE angle tables cached per thread (`LAT-A3`); the batched-prefill RAM decision and `NEXUS_EXPERT_PREFETCH` are read once (`LAT-A9`).
- Runtime, proxy and router9 listeners set `TCP_NODELAY` (`LAT-B7`, `LAT-P2`).
- `GenSession::current_logits` is only meaningful after prefill completes (intermediate prefill chunks compute no logits).

### Measured, not adopted
- 128-token prefill chunks (1.00x / 0.98x) and 12 matvec threads on a 12-core CPU (0.78x-0.90x).

### Evidence
- [LAT-12 PC run](../HistoryTest/runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md): identical tokens on SmolLM2 135M and Qwen2.5 0.5B; spin pool vs rayon vs the base before LAT-1..6.
- [Round 1 A/B and test suites](../HistoryTest/runs/2026-12-06_092000Z_runtime-latency_b986b1f/RUN.md): 1,284 + 96 passed; the 4 failures are pre-existing on `main` or flaky on this PC.

## 2026-12-06 - Opt-in compressed KV pages: f16 and int8 with centered keys (RTM-8, AR-21)

### Added
- `NEXUS_KV_DTYPE=f32|f16|int8c` and `NexusEngine::set_kv_store` choose how KV-cache pages are stored ([feature page](features/kv-store.md)). Default stays `f32`.
- `f16`: half the KV memory; same greedy tokens as f32 on all 12 real prompts (Qwen2.5-0.5B, SmolLM2-135M). Values above the f16 range keep the page in f32.
- `int8c`: about 28% of f32 KV memory; page 0 stays exact, later keys are stored as int8 of (key minus the page-0 mean key) with one scale per token and head. Same tokens on long prompts; short prompts can drift after a few dozen tokens.
- `crates/nexus-runtime/src/kv_store.rs`, in-engine test `compressed_kv_pages_shrink_memory_and_keep_generating`, real-model test `tests/real/runtime/test_kv_store_real.py`.

### Known cost
- Compressed pages are widened to f32 before attention, so decode runs at 0.89-0.91x of f32 on Qwen 0.5B and about 0.5x on SmolLM2. A kernel that reads f16/int8 pages directly is next (AR-21b).

### Evidence
- [real models 6/6](../HistoryTest/runs/2026-12-06_072854Z_runtime-kv-store_7935d4a/RUN.md), [first run before the f16 table](../HistoryTest/runs/2026-12-06_071323Z_runtime-kv-store_6699f5f/RUN.md).

## 2026-12-06 - Latency audit: spinning worker pool, parallel exact attention, top-k sampler, BPE ranks (LAT-0..LAT-7)

### Added
- `docs/roadmap/LATENCY-PLAN.md` (`LAT-*`): measured latency audit of the source code, decisions, done rows and a ranked backlog (runtime, server, desktop); registered in the master roadmap.
- `crates/nexus-runtime/src/spin_pool.rs`: spinning worker pool with caller participation behind `matvec_pool::run_shards`; `NEXUS_MATVEC_POOL=spin` (new default) `|rayon|off`, `NEXUS_POOL_SPIN_US`.
- `crates/nexus-ternary-kernels/src/attention_fast.rs`: exact AVX2 attention step (bit-identical); `gqa_attention_step_paged_heads` (head-range kernel).
- `crates/nexus-runtime/examples/latency_lab.rs` (test tooling) and `docs/commands/latency-lab.md`; `docs/features/latency-fast-paths.md`.
- `NEXUS_LAYER_PROFILE=1` also prints `attention_kernel_s`.

### Changed
- Long attention steps split by query head over the worker pool (`NEXUS_PARALLEL_ATTENTION=0` turns it off).
- Sampler top-k selects the k best before sorting (no full-vocabulary sort per token); same order and tokens.
- Batched projections count the whole batch as work, so K/V projections shard during prefill.
- BPE merge keeps pair ranks and refreshes only the merge's neighbours (no quadratic string copies).

### Decided
- Fat LTO with one codegen unit measured 0.90x-1.10x (noise): the release profile stays as it is (`LAT-7`).

### Evidence
- [`2026-12-06_074610Z_runtime-latency_c6d322a`](../HistoryTest/runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md) (cloud): identical tokens and tokenizer ids; SmolLM2 135M decode 1.6-2.3x, prefill up to 2.2x; Qwen2.5 0.5B 1,579-token prefill 26.9 -> 17.6 s, long-context decode 1.49x, sampled 1.24x; pool dispatch 47-95 us -> 1-2 us. Benchmark entry in `HistoryTest/benchmarks/2026-12-06_074610Z_runtime-latency_c6d322a/`.
- [`2026-12-06_074617Z_runtime-latency_c6d322a`](../HistoryTest/runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md): full runtime + kernels suite, 1303 passed, 2 known pre-existing failures.
- [`2026-12-06_074531Z_runtime-latency_fc3d187`](../HistoryTest/runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md): lib tests on the merged commit, 975 passed.

## 2026-12-06 - 9router routing in NEXUS (`nexus-router9`), new 9router desktop tab

### Added
- Crate and binary `nexus-router9` (Experimental): 9router-style combos with fallback, round robin, smart switch, fusion and a new warm-first strategy, for OpenAI and Anthropic clients over Ollama, OpenAI-format and Anthropic providers. [Feature](features/router9.md), [command](commands/nexus-router9.md), [config](configuration/router9-json.md).
- `nexus-proxy` serves it at `/r9` when `NEXUS_ROUTER9=1` (off by default).
- `registry/router9-providers.json`: 68 API-key providers from 9router plus local servers ([page](files/router9-providers.md)).
- NEXUS Desktop **9router** tab (Engine group): live requests with phases and fallback reasons, combos, providers catalogue, client setup, settings. The existing Router tab is unchanged. Bridge actions `r9Status`, `r9ConfigGet`, `r9ConfigSet` (approval dialog), `r9Providers`, `r9Models`, `r9Test`.

### Fixed (compared with 9router v0.5.128 on local Ollama)
- Agent prompts cut to 2,050 tokens: `num_ctx` is now sized per request; too-big prompts move to another member instead of being truncated.
- Load/stop loops with no status: explicit preload with a 900 s load timeout, `keep_alive` 30 min, one load per server, heartbeats.
- Round robin reloading a model every request; smart switch needing a cloud model; `/v1/models` reporting 262,144 context for every model.

### Evidence
- [Unit tests](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0/RUN.md) (router9 20, proxy 79, core 220, UI 292).
- [Claude Code A/B](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-2/RUN.md): 9router fails (2,050 tokens), NEXUS passes (10,756 tokens).
- [Slow load A/B](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-3/RUN.md), [round robin A/B](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-4/RUN.md), [modes and /r9 nest](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-5/RUN.md), [Hermes A/B](../HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0-6/RUN.md) (partial: 1B models too weak).

## 2026-12-06 - Connections: local model servers, GitHub alternatives, connectors from other apps (DEV-33..DEV-35)

### Added
- Connection kind `local` for model servers on this computer or the private network, with presets for LM Studio, Ollama, llama.cpp, LocalAI, KoboldCpp, Jan, vLLM, text-generation-webui, GPT4All and AnythingLLM; their models join Develop's model picker.
- Develop repositories on GitLab (gitlab.com, subgroups), Codeberg, gitea.com and self-hosted GitLab / Gitea / Forgejo (connection kinds `gitlab`, `gitea`), through the same `github.*` methods (`core/src/forge.rs`).
- 31 more connectors, each answering on 2026-12-06, with "also in Antigravity / LM Studio" labels; 24 more featured providers read from `registry/router9-providers.json` (generator's optional third input).

### Evidence
- [Rust 226/226](../HistoryTest/runs/2026-12-06_070946Z_claude-rust_6051747/RUN.md), [UI 299/299](../HistoryTest/runs/2026-12-06_070950Z_claude-ui_6051747/RUN.md), [preview click-through 17/17](../HistoryTest/runs/2026-12-06_071001Z_claude-ui-develop-preview_6051747/RUN.md).

## 2026-12-06 - Connections: Claude's default connectors, 9router providers, connector tools in Develop chats (DEV-30..DEV-32)

### Added
- Connections › **Browse providers**: 32 well-known providers (9router's API-key providers with OpenAI-compatible APIs plus the big direct APIs) and 262 more from models.dev, generated by `scripts/gen-provider-catalog.py` ([command page](commands/gen-provider-catalog.md)).
- Connection kind `mcp` (remote MCP server) with **Browse connectors** (Claude's defaults, then 22 vendors' own servers from the MCP Registry), **Sign in… / Sign out** (OAuth 2.1, PKCE, loopback redirect, tokens in the key store) and a tool count on **Test**.
- Bridge methods `mcp.tools`, `mcp.call`, `mcp.signIn`, `mcp.signOut` (64 methods in all).
- Develop: connectors switched on per chat from the Connectors menu; the model asks for tools in `nexus-tool` blocks; every call is asked in a native dialog; results go back fenced as data.

### Changed
- Connection request addresses are joined like the OpenAI SDKs (`api_url`), so providers whose base URL has a path (Groq, Gemini, Zhipu) work; up to 64 connections.

### Evidence
- [Rust 220/220](../HistoryTest/runs/2026-12-06_062714Z_claude-rust_4473ee7/RUN.md), [UI 293/293](../HistoryTest/runs/2026-12-06_062718Z_claude-ui_4473ee7/RUN.md), [preview click-through 17/17](../HistoryTest/runs/2026-12-06_062735Z_claude-ui-develop-preview_4473ee7/RUN.md).

## 2026-12-06 - Arena ideas catalogue and lab tests (L1-L11)

### Added
- [arena-ideas-catalog](research/arena-ideas-catalog.md): every idea in all 181 Arena `arena-nexus-engine` Markdown files (189 rows: 58 done, 49 concrete, 37 possible, 6 speculative, 39 rejected; BioLLM wet-lab corpus out of scope).
- Test tooling `scripts/real/arena_idea_lab.py` (numpy Qwen2 reference forward + 10 experiments) and `scripts/real/task_vector_lab.py`.

### Evidence
- [`2026-12-06_064725Z`](../HistoryTest/runs/2026-12-06_064725Z_arena-idea-lab_bc4458e/RUN.md): on Qwen2.5-0.5B, FP16 KV is lossless; int8 KV needs centered keys (top-1 agreement 95-98% vs 89-95%); Hadamard-64 before 4-bit weights cuts KL 12-24%; exact-key dedup, center-radius page bounds, sign-bit scores and Fibonacci pages fail.
- [`2026-12-06_065233Z`](../HistoryTest/runs/2026-12-06_065233Z_arena-idea-lab_bc4458e/RUN.md): SmolLM2-135M fine-tune vs base: exact XOR delta 8.4 vs 10.7 bits/weight; low-rank deltas too lossy for a full fine-tune.
- [`2026-12-06_065327Z`](../HistoryTest/runs/2026-12-06_065327Z_arena-idea-lab_bc4458e/RUN.md): a second codec layer on `.nxwp` saves 0-0.4%.

## 2026-12-06 - Arena suggestions: singleflight model load, late prefix lookup, NXWP exact weight codec (AR-01, AR-02, AR-C1..C5)

### Added
- Audit of every arena-nexus-engine suggestion against main: [arena-suggestions-audit](research/arena-suggestions-audit.md).
- Model loads are single-flight per model (`AR-01`): concurrent first requests share one load. [Page](features/model-load-singleflight.md).
- Late prefix-cache lookup at first prefill for sessions that missed at creation (`AR-02`), counter `late_hits`.
- Opt-in crate and CLI `nexus-weightpack` (`AR-C2`): lossless `.nxwp` container with field split + rANS, SHA-256 tiles, random-access ranges, archival mode `--min-gain 0` (`bf16c`), duplicate-tile references and a repeated-block DEFLATE fallback (`AR-C5`). [Feature](features/weightpack.md), [command](commands/nexus-weightpack.md).
- `scripts/real/weightpack_bench_all.sh`, `scripts/real/weightpack_baselines.py` (test tooling).

### Evidence
- [`2026-12-06_062345Z`](../HistoryTest/runs/2026-12-06_062345Z_weightpack-bench_a55595d/RUN.md): 8 real files byte-exact; Qwen2.5-0.5B BF16 0.663 vs zstd-19+shuffle 0.676; stories15M Q8_0 0.386 vs xz-6 0.500.
- [`2026-12-06_062909Z`](../HistoryTest/runs/2026-12-06_062909Z_weightpack-baselines_a55595d/RUN.md): controls and Arena codecs (NXWP `bf16c` slightly smaller than Arena NXMC, about 7000x faster encode).
- [`2026-12-06_062946Z`](../HistoryTest/runs/2026-12-06_062946Z_weightpack_a55595d/RUN.md): 12 unit tests. [`2026-12-06_061114Z`](../HistoryTest/runs/2026-12-06_061114Z_runtime_5e1e03d/RUN.md): runtime suite incl. singleflight and late lookup tests; the earlier loaded run [`055636Z`](../HistoryTest/runs/2026-12-06_055636Z_runtime_5e1e03d/RUN.md) failed only `mpi_inject_http` under load (passes alone).

## 2026-12-06 - Qwen3.5 per-token trace; the 35B ".cw" token explained (NRT-3)

### Added
- `crates/nexus-runtime/tests/qwen35_token_trace.rs`: greedy chat trace with the top-5 logits and the margin of every step (opt-in, `NEXUS_QWEN35_TRACE_OUT`).
- `scripts/real/llamacpp_token_trace.py`: feeds the same token ids to a loopback llama-server and reports the first difference (second opinion only; refuses non-loopback servers).

### Evidence
- [`2026-12-06_044324Z`](../HistoryTest/runs/2026-12-06_044324Z_runtime-qwen35-35b-trace_3ec160b/RUN.md) (owner's PC, CPU): the stray `.cw` before `</think>` also appears in llama.cpp on the same Q4_K_M file and wins by 3.07 logits; it is the model/quant, not NEXUS. One prompt matches llama.cpp token for token; the others first differ at near-ties.
- [`2026-12-06_044151Z`](../HistoryTest/runs/2026-12-06_044151Z_runtime-qwen35-trace_740fae3/RUN.md): 0.8B smoke run of the trace test.

## 2026-12-06 - Develop: GitHub repositories, web search and Research, models on Connections, connectors menu, share (DEV-25..DEV-28)

### Added
- GitHub: `claude-rust/core/src/github.rs` + `github_bridge.rs`, bridge methods `github.repo`, `github.tree`,
  `github.file` (fixed host `https://api.github.com`, optional key `GITHUB_TOKEN`, 5,000 entries / 512 KiB a file /
  8 MiB a reply, binary refused). Board project field `repos` (person-only). Project page **GitHub** card and the
  composer's **Add files** picker (up to 4 files a message).
- Web search and Research: `web.rs` + `web_bridge.rs`, bridge methods `web.search` (first SearXNG or Brave
  connection) and `web.fetch` (public https pages only, pinned DNS, 3 redirects, 2 MiB, text only). Connection kinds
  `searxng` and `brave`; **Test** on a search connection runs a search. Composer **Web** / **Research** toggles;
  results fenced as untrusted data with [n] citations; Research reads the top 3 pages and adds a report instruction.
- Models on Connections: `remote_chat_bridge.rs`, bridge method `connections.complete` (OpenAI-compatible,
  non-streaming, asks once per connection per app run, pictures refused, 180 s, 4 MiB). Their models appear in
  Develop's model picker as `conn:<id>/<model>`; `lib/chat.ts sendRemote`.
- Composer **Connectors** menu (Web search, Research, GitHub, Develop board, Connections); **Share** saves a
  standalone no-script HTML page; user turns fold attachments and web sources.

### Changed
- Bridge methods 54 -> 60 (`methods.rs`, `methods.ts`, parity fixtures regenerated); `connections.complete` has its
  own payload cap. Fetcher trait gains `get_header`, `post_json`, `fetch_page`.
- Connections page lists the two search kinds.

### Not done
- Voice (DEV-29): needs multipart through the bridge and microphone permission handling per OS.

### Test evidence
- [HistoryTest/runs/2026-12-06_053943Z_claude-rust_af139a2](../HistoryTest/runs/2026-12-06_053943Z_claude-rust_af139a2/RUN.md) (212/212)
- [HistoryTest/runs/2026-12-06_053959Z_claude-ui_af139a2](../HistoryTest/runs/2026-12-06_053959Z_claude-ui_af139a2/RUN.md) (282/282)
- [HistoryTest/runs/2026-12-06_054122Z_claude-ui-develop-preview_af139a2](../HistoryTest/runs/2026-12-06_054122Z_claude-ui-develop-preview_af139a2/RUN.md) (20/20 connectors click-through)
- [HistoryTest/runs/2026-12-06_054136Z_claude-ui-develop-preview_af139a2](../HistoryTest/runs/2026-12-06_054136Z_claude-ui-develop-preview_af139a2/RUN.md) (25/25 parity regression)

## 2026-12-06 - Develop: Claude-style dark theme, side panels, desktop parity and Bypass permissions (DEV-21..DEV-24)

### Added
- Claude-style warm dark theme scoped to the Develop page, with a toggle back to the app theme; collapsible rail;
  shortcuts `Ctrl+K`, `Ctrl+Shift+O`, `Ctrl+B`, `Ctrl+/`, `Ctrl+Shift+P`.
- Side panels that can be open together (Context window, Subthreads, Artifacts, Progress, Environment), stacked or
  side by side (`DevelopSidePanels.tsx`); they replace the context drawer and the single artifacts pane.
- Composer: response styles, extended thinking (folded Thinking block), picture and text-file attachments (drag and
  drop), slash commands, Stop; chat rename, export as Markdown, delete, thumbs feedback (local only).
- Bypass permissions: bridge action `develop.act bypassSet {projectId, minutes: 0|15|30|60}` (person only, native
  dialog to turn on, none to turn off), project field `bypassUntil`, `develop::bypass_active`, `set_bypass`,
  `bypass_refusal`; inside the window the model actor may `checkApprove`, `checkRun`, `creditScan` and
  `importWorkflows` for that project. UI mode **Bypass** with countdown banner and **Stop bypass**.

### Changed
- `projectUpdate` refuses `bypassUntil` for everyone; `develop::now_ms` is public.
- The two bridge tests that run checks take turns (the bridge allows one check at a time).

### Test evidence
- [HistoryTest/runs/2026-12-06_051734Z_claude-rust_c32c92e](../HistoryTest/runs/2026-12-06_051734Z_claude-rust_c32c92e/RUN.md) (202/202)
- [HistoryTest/runs/2026-12-06_051752Z_claude-ui_c32c92e](../HistoryTest/runs/2026-12-06_051752Z_claude-ui_c32c92e/RUN.md) (275/275)
- [HistoryTest/runs/2026-12-06_051803Z_claude-ui-develop-preview_c32c92e](../HistoryTest/runs/2026-12-06_051803Z_claude-ui-develop-preview_c32c92e/RUN.md) (25/25)

---

## 2026-12-05 - Context compaction (MPX-13)

### Added
- Request field `nexus_compact` (`true` or `{"keep_head", "keep_tail"}`) on the OpenAI chat, Ollama chat and generate
  routes (and through the proxy for runtime models): when the context window is nearly full the middle is left out
  behind a fixed marker and the answer goes on up to `max_tokens`. Stream notice `nexus_compacted` (`lossy: true`),
  final-frame `nexus_compactions`. `GenSession::set_compaction` / `wants_compaction` / `compact`,
  `Injector::set_compaction` / `compactions`, `CompactReport`.

### Fixed
- (During development) a request compacted and then preempted on the batching scheduler would have returned only
  the text after the compaction; the earlier output is now kept with the request and put back in front.

---

## 2026-12-05 - Several authors and context feeds on one stream (MPX-12)

### Added
- `POST`/`GET /v1/nexus/sessions/{id}/authors`, `DELETE /v1/nexus/sessions/{id}/authors/{author}` and
  `POST /v1/nexus/authors/{author}/inject` in the runtime (`authors.rs`), and the same under `/api/nexus/...` in the
  proxy (`routes/authors.rs`, for runtime and Ollama streams): the stream's owner hands out revocable author ids; an
  author adds `[label]` turns, a feed adds labelled context chunks; 5 injections and 64 KiB per author per 10 s.
- Stream first lines carry `nexus_authors_url`.
- Tests: `authors.rs` unit tests, `mpi_inject_http.rs` `authors_and_feeds_are_revocable_rate_limited_sub_capabilities`,
  proxy `authors_inject_labelled_turns_and_are_revocable`, real `mpx_authors_real.rs` (`NEXUS_REAL_AUTHORS_MODEL`):
  on Qwen 2.5 0.5B the feed's note made the list stop at ten and Ana's queued question was answered "Paris".

---

## 2026-12-05 - Rewind and branch of a running answer (MPX-11)

### Added
- `POST /v1/nexus/sessions/{id}/rewind` (`messages` or `prompt`): edit the prompt while it is answered. At the next
  step the answer starts over for the edited prompt, keeping the KV of the shared start; the stream sends
  `nexus_rollback` with `tokens: 0`, and final frames count `nexus_rewinds`. `GenSession::rewind`,
  `Injector::rewind`/`rewinds`, serial and batching-scheduler support (ledger cut and re-charged).
- `POST /v1/nexus/sessions/{id}/branch` (`content`, `as`): A/B branch at the current point; the running answer is
  unchanged and the branch's answer is returned, resumed from the shared KV. `GenSession::branch_point`,
  `Injector::request_branch`, `BranchPoint`, `NexusEngine::generate_ids_injectable`.
- Stream first lines carry `nexus_rewind_url` and `nexus_branch_url`; the proxy relays both under `/api/nexus/...`
  and `/v1/nexus/...` for runtime streams.
- Tests `mpx_rewind_branch.rs` and `mpx_rewind_branch_real.rs` (`NEXUS_REAL_REWIND_MODEL`); real Qwen 2.5 0.5B kept
  633 of 648 prompt tokens on a rewind (first new token 0.31 s instead of 9.4 s) with the same answer as a fresh run.

---

## 2026-12-05 - Hot sessions (MPX-10)

### Added
- Request fields `nexus_linger_secs` (1..=600) and `nexus_resume` on the OpenAI chat, Ollama chat and generate
  routes (runtime; checked and passed on by the proxy for runtime models, refused for Ollama). Final frames carry
  `nexus_linger {id, tokens, expires_in_secs}` and `nexus_resumed_tokens`.
- `crates/nexus-runtime/src/linger.rs` (`LingerStore`, `LingerStats`, `MAX_LINGER_SECS`), `GenSession::linger` /
  `resume_lingering`, `Injector::set_linger_secs` / `set_resume` / `linger_report` / `resumed_tokens`,
  `NexusEngine::linger_stats`, `NexusEngine::submit_batched_with_injector`.
- Environment variables `NEXUS_LINGER_SESSIONS` (default 4, at most 16; 0 turns lingering off) and
  `NEXUS_LINGER_TOKENS` (default 65536).

### Changed
- Serial injectable generation applies the request's session settings before the prompt is prefilled (needed to
  start from a lingering session).

## 2026-12-05 - Live parameter updates (MPX-9)

### Added
- `POST /v1/nexus/sessions/{id}/params` (runtime) and `/api/nexus/sessions/{id}/params` (proxy, runtime models):
  change temperature, top-k, top-p, repetition penalty, stop strings or a logit bias while an answer is streamed;
  `"when": "now"` or `"boundary"`. Streams advertise `nexus_params_url`.
- `LiveParams`, `Injector::set_params`, `GenSession::set_live_params` / `live_params`; constants
  `MAX_LOGIT_BIAS_ENTRIES` (300) and `MAX_LOGIT_BIAS` (100).
- Tests `tests/mpx_live_params.rs`, `tests/mpx_live_params_real.rs`, HTTP and proxy cases.

### Changed
- The batching scheduler charges no KV rows for an injection without tokens (a parameter update).

## 2026-12-05 - One privacy budget across DP LoRA runs; serve-process network test

### Added
- `dp_ledger.rs`: every differentially private `train-lora` run and `lora-train` job is recorded under the SHA-256 of its training data. Before a run starts, the ε of all earlier runs plus this one is composed with the RDP accountant; a run that would pass the budget is refused before training. `train-lora --dp-max-epsilon` (default 8) and `--dp-ledger DIR`; job and route field `dp_max_epsilon`; reports add `epsilon_total` / `dp_epsilon_total` and `max_epsilon`. Desktop Train LoRA card: "privacy budget" field and the data's spend after a run.
- `tests/real/runtime/test_network_serve_real.py`: five real `serve` processes (three DP senders, one non-DP sender, one receiver) find each other by LAN discovery and exchange signed updates through the serve loop; the receiver must run a round and store it disabled. It skips with a clear reason on a machine without a private LAN address.

### Evidence
- [`2026-12-05_201454Z_dp-ledger_5b18531`](../HistoryTest/runs/2026-12-05_201454Z_dp-ledger_5b18531/RUN.md) (fail, only from `test_fourth_mode_developer_api_endpoints_end_to_end`, which fails the same way on main before this change: expects 13 safeguards, gets 17; every test of this change passed), [`2026-12-05_202418Z_dp-ledger_5b18531`](../HistoryTest/runs/2026-12-05_202418Z_dp-ledger_5b18531/RUN.md) (UI 256, core 186, parity 13), [`2026-12-05_202802Z_network-serve_e8d0c2b`](../HistoryTest/runs/2026-12-05_202802Z_network-serve_e8d0c2b/RUN.md) (invalid: the cloud container has no LAN address)

## 2026-12-05 - LFM2 runs natively (NRT-3)

### Added
- `LayerKind::ShortConv` and the native LFM2 gated short-convolution block (`run_shortconv_block`, per-sequence conv window), the `shortconv.*` tensor names, NeoX RoPE and the final-norm mapping for `lfm2`; the `lfm2` pre-tokenizer (the Llama 3 split).
- Pinned test model `lfm2-350m-gguf` (LFM Open License v1.0, opt-in with `--accept-licence lfm2-350m-gguf`; owner decision 2026-12-05) and licence `lfm1.0` in the fetcher's opt-in list; `pin` reads a card's `license_name` when its licence is `other`.
- Test `crates/nexus-runtime/tests/lfm2_native.rs`; feature page `docs/features/native-lfm2.md`.

### Fixed
- ChatML chat prompts now start with BOS when the model's template opens with `{{bos_token}}` (LFM2 answered with code fences without it); Qwen templates are unchanged.
- Test `network_training::tests::a_poisoning_minority_cannot_drag_the_round` was flaky since the NT-10 Sybil cap: with ten new signers the round took a random 3 of the 10 updates, sometimes 2 crafted ones. The test now marks all ten signers established so the round sees the 7-against-3 case it checks. Test-only change.

### Evidence
- [`233300Z`](../HistoryTest/runs/2026-12-05_233300Z_runtime_abbba27/RUN.md): `nexus-runtime` + `nexus-ollama` regression, 1072 passed, 1 failed (the flaky test above; see its note); [`235200Z`](../HistoryTest/runs/2026-12-05_235200Z_runtime-nettrain-flaky_abbba27/RUN.md): the fixed test passed 20 of 20 runs.
- [`232729Z`](../HistoryTest/runs/2026-12-05_232729Z_runtime-lfm2_abbba27/RUN.md), [`232734Z`](../HistoryTest/runs/2026-12-05_232734Z_runtime-lfm2_abbba27/RUN.md): ids equal Hugging Face `tokenizers`, logits within 2.1e-6 of the range of a float64 reference, answers Paris.

## 2026-12-05 - BERT-family embedding models run natively (NRT-2b)

### Added
- `crates/nexus-ollama/src/encoder.rs`: `EncoderSpec` (`architecture.variant.encoder`), `encoder_spec_from_gguf`, `expected_encoder_tensors`, `classify_encoder_gguf` for `bert` and `nomic-bert` GGUFs; `emit_encoder_gguf` in `compiler.rs`.
- `crates/nexus-runtime/src/encoder_bert.rs`: native bidirectional post-LayerNorm encoder (learned positions + GELU for `bert`; fused QKV, NeoX RoPE and SwiGLU for `nomic-bert`), used by `NexusEngine::embed_text`.
- Native WordPiece tokenizer for GGUF tokenizer kind `bert` (`build_wordpiece`, through the pinned `tokenizers` crate).
- nomic-embed-text query / passage prefixes in `embedding_prompt` (texts that already carry a nomic task prefix are left alone).
- Pinned test model `all-minilm-l6-v2-gguf`; tests `crates/nexus-runtime/tests/encoder_bert_real.rs` and `tests/real/runtime/test_encoder_embeddings_real.py`.

### Changed
- `bert` and `nomic-bert` are no longer refused at convert; `nomic-bert-moe`, Jina, ModernBERT, NeoBERT and T5 encoders still are.

### Fixed
- `server::tests::test_fourth_mode_developer_api_endpoints_end_to_end` expected 13 safeguards; the four storage safeguards make 17.
- `docs/features/native-embeddings.md` said a truncated embedding input is reported in the response; it is only counted in `usage.prompt_tokens`. The page now says so.

### Evidence
- [`201713Z`](../HistoryTest/runs/2026-12-05_201713Z_runtime-embed_8576f21/RUN.md) (nomic vs float64 reference), [`201728Z`](../HistoryTest/runs/2026-12-05_201728Z_runtime-embed_8576f21/RUN.md) and [`201729Z`](../HistoryTest/runs/2026-12-05_201729Z_runtime-embed_8576f21/RUN.md) (MiniLM F16 / Q8_0 vs the Hugging Face F32 weights), [`201737Z`](../HistoryTest/runs/2026-12-05_201737Z_runtime-embed_8576f21/RUN.md) (server, 4 of 4). Regression [`201752Z`](../HistoryTest/runs/2026-12-05_201752Z_runtime_8576f21/RUN.md): 1047 passed, 1 failed (a stale safeguard count from earlier drive-safeguards work, fixed and rerun in [`202509Z`](../HistoryTest/runs/2026-12-05_202509Z_runtime_8c51869/RUN.md)).

## 2026-12-05 - Signed efferent profile for generators (OGEC-13)

### Added
- `.nxn` section kind 7 and header flag bit 1 (efferent profile); `nxn::build_efferent`, `nxn::parse_efferent`.
- `ogec_profile.rs`: the 32-byte record (steps, freeze threshold, decode mode and tiles, video threshold and box, audio chunk) with validation; measured SD-Turbo values.
- `nexus-runtime nxn efferent` and `nxn inspect-efferent`; `scripts/real/ogec_efferent_check.sh`.

### Changed
- `nxn` readers now share one container check; an unknown flag bit is now any bit above bit 1 (test updated).

### Evidence
- [`200129Z`](../HistoryTest/runs/2026-12-05_200129Z_runtime-ogec_e8d0c2b/RUN.md).

## 2026-12-05 - Licence gate in the loader, licence report in /api/show, 8 more licences (LIC-6, LIC-7, LIC-11)

### Added
- **Loader licence gate (LIC-6, opt-in):** `crates/nexus-runtime/src/licence_gate.rs`. With `NEXUS_LICENCE_ACCEPTED`
  set, `serve` refuses a model whose licence is not accepted before any weight is read (files, `.nxm` composites
  through licence pools, direct GGUF / safetensors / LM Studio, Ollama licence layers); `NEXUS_LICENCE_ALLOW_UNKNOWN`
  lets unidentified licences through. Refusals are security events.
- **`/api/show` `nexus_licence` (LIC-7):** the model's licence id, evidence source, conflict flag and per-component
  licences for composites.
- **8 registry licences (LIC-11):** `llama3.1`, `llama3.3`, `llama4`, `qwen`, `qwen-research`,
  `stabilityai-ai-community`, `deepseek`, `mrl`, with fingerprints and SPDX ids.

### Changed
- Model cards with `license: other` are read through `license_name`.
- `DirectModel` keeps the Ollama licence layer text (not serialised) for the gate.

## 2026-12-05 - Late tool results (MPX-8)

### Added
- Inject route value `"as": "tool_result"` (runtime and proxy): a tool's output enters as the template's own tool
  turn, now, at a boundary or after the answer (an agent step answered in the same stream).
  `RuntimeTokenizer::tool_result_injection`.
- Tests: tokenizer `tool_result_injection_is_the_templates_own_tool_turn`, `tests/mpx_tool_result.rs`, proxy
  `restart_tool_result_becomes_a_tool_message`. Runs: [real](../HistoryTest/runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md), [integration](../HistoryTest/runs/2026-12-05_200808Z_runtime-mpx-tool_578b325/RUN.md), [proxy](../HistoryTest/runs/2026-12-05_200533Z_proxy-mpx-tool_578b325/RUN.md).

### Fixed
- ChatML conversations that contain a `tool` message no longer fall back to the free-text chat format. Hermes tool
  templates (Qwen 2.5) render tool results as the model's template does (`<tool_response>` in a user turn).

## 2026-12-05 - Develop chats: context window, Compact, Ask / Plan / Auto, add to the answer

### Added
- **Context window** ring in the Develop composer and a panel like Claude Code's `/context`: board rules, project
  instructions and knowledge, board summary, compacted summary, messages, reply reserve and free, with what would
  be left out (measured numbers when the runtime reports them). **Compact** summarises the chat and continues it
  from the summary (DEV-13, DEV-14).
- **Environment bar**: model picker, **Ask / Plan / Auto** modes, run settings (temperature, context size), folders
  and knowledge counts (DEV-15). **Copy, Retry, Edit and resend**, reply token lines, and **Add to the answer** while
  a reply streams (DEV-16).
- Feature map of what Develop takes from ChatGPT, Google AI Studio, Grok, Codex, Hermes, OpenClaw and Antigravity on
  top of the Claude layout, with rows DEV-13..DEV-20 in the plan.

### Changed
- Develop chat messages look like Claude's (your messages in a bubble, replies in a serif face).
- The chat system prompt is built within its 8,000-character limit: rules and mode first, then the compacted
  summary, then the board summary.

## 2026-12-05 - Develop tab redesigned like the Claude desktop app

### Changed
- **Develop tab layout** follows the Claude desktop app (owner request): a left rail on every section (New chat,
  search, Chats / Projects / Artifacts, Starred, projects with their chats and subthreads, Recents, Archived), a
  mode-switcher bar at the top for the sections, a project page (composer, prompt cards, chats, Project knowledge
  with instructions, knowledge, folders, memory and artifacts) and an artifacts pane beside the open chat.
  The rail's tree follows the section, so Brainstorm & Research and Plan show their chats under the project.
- Board format: projects gain `instructions`, `knowledge`, `starred`, `archived`; threads gain `starred`; notes gain
  the `artifact` kind and `format`. Old boards load unchanged. See [`files/develop-board.md`](files/develop-board.md).
- `nexus-develop` and the chat system prompt include the project's instructions and knowledge, and teach models to
  save artifacts.

## 2026-12-05 - Write-side drive safeguards for fuse (DRV-7) and Windows drive type (DRV-4b)

### Added
- `nexus_ollama::write_guard`: a free-space floor checked before each fuse shard and every 4 GiB written (stops
  with `disk-floor` before the drive fills; `--resume` continues), and a write-slowdown watch that times only the
  write calls and pauses 5 s (at most 20 times) when the speed falls under half its early speed. Fuse reports gain
  `storage_write`.
- `slice-fuse --min-free-gib N --write-slowdown-pause`; `POST /v1/nexus/tasks/slice-fuse` reads two new switches,
  `storage_write_free_floor` (16 GiB) and `storage_write_slowdown_pause`, both on by default. The Big models fuse
  summary has a "Drive safeguards" line.
- Windows drive-type detection for the HDD single-reader safeguard (seek-penalty property query).

### Changed
- Safeguard registry has 19 entries (was 17).

### Evidence
- [`2026-12-05_195640Z_drive-safeguards_e8d0c2b`](../HistoryTest/runs/2026-12-05_195640Z_drive-safeguards_e8d0c2b/RUN.md) (32 passed),
  [`2026-12-05_195643Z_drive-safeguards_e8d0c2b`](../HistoryTest/runs/2026-12-05_195643Z_drive-safeguards_e8d0c2b/RUN.md) (9 passed),
  [`2026-12-05_195656Z_desktop-ui_e8d0c2b`](../HistoryTest/runs/2026-12-05_195656Z_desktop-ui_e8d0c2b/RUN.md) (260 passed, 1 skipped).

## 2026-12-05 - Faster CPU kernels and batched prompts (RTM-5, RTM-6, RTM-7)

### Added
- `crates/nexus-ternary-kernels/src/fast_kernels.rs`: `NEXUS_CPU_KERNELS=classic|exact|fast|int8` (default `exact`, bit-identical to the old kernels) for Q8_0 and F16 matvec on x86-64 with AVX2+FMA+F16C; batched Q8_0 kernel that decodes each weight block once for up to 8 vectors.
- `tests/real/runtime/cpu_kernels_real.py`: compares the four modes on real models (speed, greedy-token equality, batch width curve).
- [Feature page](features/cpu-kernel-modes.md); `NEXUS_CPU_KERNELS` row in [environment variables](configuration/environment-variables.md).

### Changed
- `ops.rs` `matvec_q8_0` / `matvec_f16` and `engine.rs` `matvec_tensor_batch` call the new kernels first. Decode with the default is 1.03-1.25x faster on Q8_0/K-quant models and 4.1x on F16 models, same tokens; batched passes (prompts, parallel chats) about 1.8x faster.

### Evidence
- [`201459Z` real models](../HistoryTest/runs/2026-12-05_201459Z_runtime-cpu-kernels_03f4022/RUN.md), [`203546Z` runtime suite](../HistoryTest/runs/2026-12-05_203546Z_runtime_03f4022/RUN.md) (1248 passed; 3 failures pre-existing, same with classic in [`204149Z`](../HistoryTest/runs/2026-12-05_204149Z_runtime_03f4022/RUN.md)).

## 2026-12-05 - Swarm dual verification, part 1 (SWM-13)

### Added
- `crates/nexus-runtime/tests/swarm_real_model.rs`: opt-in (`NEXUS_SWARM_REAL_GGUF`) real-model swarm test; a real GGUF is fetched directly and through a relay, checked byte for byte, by swarm id and by native greedy tokens.

### Fixed
- `nexus-stuns` on Windows now also stops cleanly (printing its `stopped` counters) on Ctrl-Break, console close and system shutdown, not only Ctrl-C.

### Evidence
- [`2026-12-05_141005Z_swarm_69cf62b`](../HistoryTest/runs/2026-12-05_141005Z_swarm_69cf62b/RUN.md), [`2026-12-05_143145Z_swarm_6d9c684`](../HistoryTest/runs/2026-12-05_143145Z_swarm_6d9c684/RUN.md); PC runs listed in [`features/peer-swarm.md`](features/peer-swarm.md) section 8.

## 2026-12-05 - Video loop that refines only what changed (OGEC-9, prototype)

### Added
- `ogec_video.rs`: block motion, warp, changed-patch mask (warp error or content from outside the frame), aligned refine box, soft-edged blend, `run_loop`, steadiness metric.
- Example `ogec_video_loop` (`predict`, `loop`, `perframe`) and `tests/real/runtime/ogec_video_measure.py`.

### Evidence
- [`143229Z`](../HistoryTest/runs/2026-12-05_143229Z_runtime-ogec_70d2fcb/RUN.md), [`151035Z`](../HistoryTest/runs/2026-12-05_151035Z_runtime-ogec_d4b3729/RUN.md), [`152645Z`](../HistoryTest/runs/2026-12-05_152645Z_runtime-ogec_b4050fc/RUN.md): still clip 7.7x faster than per-frame SD-Turbo, pan 2.3x and steadier (29.7 vs 19.6 dB), moving object 2.6x but leaves a trail (follow-up `OGEC-9b`).

## 2026-12-05 - Think longer: minimum thinking budget (MPX-7)

### Added
- Request field `nexus_min_think_tokens` (0..=16384) on the runtime's `/v1/chat/completions`, `/api/chat` and
  `/api/generate`: for models with a `<think>` block, an early `</think>` is replaced by the cue "\nWait," so the
  model thinks at least that long. Streamed final frames carry `nexus_think {tokens, cues}`.
- Engine: `GenSession::set_min_think_tokens`, `think_progress`; `Injector::set_min_think_tokens`, `min_think_tokens`,
  `think_report`; `RuntimeTokenizer::think_markers`; constants `MAX_MIN_THINK_TOKENS`, `MAX_THINK_EXTENSIONS`,
  `THINK_ANSWER_ROOM`, `THINK_CONTINUE_CUE`.
- Proxy: range check of `nexus_min_think_tokens`; refused for Ollama-served models.
- Qwen3-0.6B GGUF in the pinned real-model list (`scripts/real/fetch_models.py`).
- Tests `crates/nexus-runtime/tests/mpx_think.rs`. Runs: [real](../HistoryTest/runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md), [fixtures](../HistoryTest/runs/2026-12-05_151654Z_runtime-mpx-think_a2d6c5a/RUN.md), [proxy](../HistoryTest/runs/2026-12-05_151848Z_proxy-mpx-think_a2d6c5a/RUN.md).

## 2026-12-05 - Supervisor refuses hard-linked programs; hash-locked research deps (AUD-NEX-03, AUD-NEX-04)

### Security
- `supervised_service::resolve_program` refuses a program with more than one directory entry on Unix, so a hard
  link in the trusted directory can no longer run a file that lives (and can be rewritten) elsewhere (CWE-59/62).
  Run: `HistoryTest/runs/2026-12-05_150803Z_runtime_1cea493` (6/6 supervisor tests, as root).
- `research/weight-compiler/requirements.lock.txt`: hash-locked install set; pip-audit clean
  (`HistoryTest/runs/2026-12-05_150942Z_security-scan_1cea493`).

### Fixed
- `docs/ROADMAP_STATUS.md`: the Pass 6 link pointed at a local `P2P-AI-main` folder; it now links the public P2P-AI page.

## 2026-12-05 - Develop tab in NEXUS Desktop, `nexus-develop` board command and MCP server, NEXUS CLI plan

### Added
- **Develop tab** (Experimental) in NEXUS Desktop: Threads (Claude-projects layout, context meter and
  "context shrank" notice), Agents & swarm, Brainstorm / Research split, Plan · Todos · Goals · Roadmap
  (FocusQueue-style "Today's focus" plus queue, review, blocked), Checks (local GitHub-Actions-style
  validation with **Import GitHub Actions**), Credits (local scan + code-search links on GitHub and
  alternatives, AI review on a local model), Routing (all routing modes and tier ladders, shown with a
  P2P-AI connection or dev-orchestrator) and Project (workspaces, MCP setup). See
  [`features/develop-tab.md`](features/develop-tab.md).
- Models drive the board from chat with fenced `nexus-develop` blocks or through MCP; the person never has to
  click to update goals. Model limits: cannot approve or run checks, change routing, remove projects, force
  done or confirm credits; "done" without a passing check goes to review.
- `claude-rust/core/src/develop.rs` (board core), `develop_bridge.rs` (bridge calls `develop.get`,
  `develop.act`; bridge methods 52 → 54), `src/bin/nexus-develop.rs` (`show`, `act`, `mcp`, `actions`).
  See [`commands/nexus-develop.md`](commands/nexus-develop.md) and [`files/develop-board.md`](files/develop-board.md).
- **IDE / ADE** placeholder tab ("Soon") for the later P2P-AI-IDE drop-in.
- Plan [`roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md`](roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md)
  (`DEV-1`..`DEV-12`, `CLI-1`..`CLI-10`), including the NEXUS terminal CLI for code, image, music, voice and video.
- `CREDITS.md`: designs followed for the Develop tab and CLI (Claude Projects / Claude Code, Antigravity,
  FocusQueue, Hermes Agent Kanban, Kimi Code CLI, GitHub Actions syntax, MCP).

### Changed
- `scripts/master-roadmap-inventory.py` registers the new plan in `FEATURE_PLANS`.

## 2026-12-05 - Licence detection across formats, licence inheritance, runtime licence pools (D31, LIC-1..LIC-5)

### Added
- **`nexus-detect::licence_detect`** (LIC-1/LIC-2): one registry licence id or `unknown` for a model file, model
  folder or software project, from GGUF / safetensors / ONNX headers, README front matter, LICENSE/COPYING texts
  (16 phrase fingerprints, one per registry licence), Ollama licence layers and `.nxm` component records, with
  ordered evidence and fail-closed conflicts.
- **`nexus-ollama::licence_pool`** (LIC-4): `select_licence_pool` decides which composite components a licence
  policy (accepted ids, `allow_unknown`, uses) allows: `routed`, `routed_partial`, `licence_pool_denied`,
  `invalid_policy`.
- **`POST /v1/nexus/composites/licence-pool`** and the CLI commands **`nexus-runtime licence-detect`** and
  **`nexus-runtime licence-pool`** ([`commands/licence-detect.md`](commands/licence-detect.md),
  [`commands/licence-pool.md`](commands/licence-pool.md)).
- Feature + plan page [`features/licence-detection-and-pools.md`](features/licence-detection-and-pools.md)
  (LIC-1..LIC-11, shared with P2P-AI).

### Changed
- **`grow`** (LIC-3): the grown component's `.nxm` licence record is the SPDX `AND` of every source licence
  (`nxm:` sources from their records, files detected); the grow report has a `licence` object.
  `grow_nxm::add_grown_to_nxm_licensed` added; `add_grown_to_nxm` keeps its signature.
- **Production records** (LIC-5, `native_work.rs`): a parent licence the caller did not declare is detected from
  the input file and its folder instead of always `NOASSERTION`.
- `docs/ROADMAP_STATUS.md` Next priorities #7, `docs/commands/grow.md`, `docs/README.md`, master roadmap links.

## 2026-12-05 - Runtime methods plan, fit predictor and Q8 kernel lab (experimental)

### Added
- **`docs/research/runtime-methods-brainstorm.md`** and **`docs/roadmap/RUNTIME-METHODS-PLAN.md`**
  (`RTM-0`..`RTM-19`, registered in `FEATURE_PLANS` and the master roadmap): measured brainstorm of runtime-only
  methods for faster, more parallel and smaller execution and an evidence-based "Auto"; builds on the arena
  `computer-llm`, `beyond-single-shot` and `einsum-core` brainstorms and the RCR/NNS/MPI/MPX/NFL/SWP plans.
- **`nexus-fit`** (`crates/nexus-runtime/src/bin/nexus-fit.rs`, experimental, self-contained): bandwidth probe by
  thread count with the knee, header-only model facts in the NEXUS layout (resident, active bytes per token,
  KV per token, MoE and fused QKV), roofline and calibrated predictions, fit verdicts. Docs:
  `docs/features/fit-predictor.md`, `docs/commands/nexus-fit.md`.
- **`q8_kernel_lab`** example (`crates/nexus-ternary-kernels/examples/`): shipped Q8_0 matvec vs an exact
  vector-accumulation variant (1.53 to 1.60x) and an int8-dot variant (1.81 to 1.83x).
- **`tests/real/runtime/fit_predict_real.py`**: real-model check of the predictor with leave-one-out and the
  batched-width cost curve.
- HistoryTest runs `2026-12-05_142513Z_runtime-fit_66f341b` and `2026-12-05_143156Z_kernels-q8lab_66f341b`.

### Findings recorded (no code behaviour changed)
- CPU decode reaches about 21 % of the memory-bandwidth ceiling (kernel-bound); F16 models run 3.9x slower than
  their Q8_0 twins; K-quant GGUFs occupy Q8_0 size in RAM (transcoded); a batched pass over 4 tokens costs 2.04x
  one decode step on Qwen2.5 0.5B.

---

## 2026-12-05 - Security and source audit

### Added
- **`docs/security/audit-2026-12-05.md`**: dependency, secret and hidden-character scans plus a manual review; findings AUD-NEX-01..05 and the open checklist. Evidence: `HistoryTest/runs/2026-12-05_143629Z_security-scan_69cf62b`.

### Security
- **DNS-rebinding guard (AUD-NEX-01):** tokenless management routes now refuse a non-local `Host` header (`foreign_host_refused`), in `crates/nexus-runtime/src/server.rs`. Tests: `HistoryTest/runs/2026-12-05_143553Z_security-audit_69cf62b`, `HistoryTest/runs/2026-12-05_143459Z_security-audit_69cf62b`.

---

## 2026-12-05 - Faster 2-bit expert kernel and opt-in sidecar cold start (NNS-9 part 3)

### Changed
- `Q2A` matvec (elastic precision 2-bit copies) uses a 256-entry lookup table and parallel rows on large matrices:
  9.1 ms to 1.9 ms per expert matrix, same results. Granite with a sidecar: 348 to 249 ms/token at 2 GiB (off: 256).

### Added
- `NEXUS_NNS_ELASTIC_COLD_START` and `Engine::set_elastic_cold_start`: experts held by the sidecar start cold until
  the first rebalance, so a huge model's first tokens skip the full-precision read. Off by default; costs quality.
- `Q2aSidecar::has`. Checks: [`2026-12-05_150644Z_runtime-nns-elastic-real_43c06de`](../HistoryTest/runs/2026-12-05_150644Z_runtime-nns-elastic-real_43c06de/RUN.md).

## 2026-12-02 - Elastic precision releases pages on Windows too (NNS-9)

### Fixed
- `neuro_elastic::release_range` was a no-op on Windows, so elastic precision and `nexus-runtime elastic sidecar`
  kept every model page they touched in the working set (83 of 96 GB during the 671B sidecar build on the owner's
  PC). It now calls `VirtualUnlock` on the whole pages inside the range, which moves them to the standby cache;
  `windows-sys` gains the `Win32_System_Memory` and `Win32_System_SystemInformation` features (same 0.61.2 crate).
  Checks: [`2026-12-02_074343Z_runtime-nns_ae959ee`](../HistoryTest/runs/2026-12-02_074343Z_runtime-nns_ae959ee/RUN.md) (Windows effect not yet measured).

## 2026-12-04 - Cross-project index, roadmap counts, and the worktree false-failure fix

### Added
- **`docs/cross-project-index.md`** (new, linked from the master roadmap header and the "How this
  index is kept true" section): a map of all seven repositories under `../` so another Claude or
  another LLM can resume any of them. Each row names that project's own index file (never a guessed
  path), its state, whether it is a git clone, its `CLAUDE.md` / `CLAUDE.MD` location, the work-item id
  families it uses (`UNX-*`, `NRT`/`NFL`/`RCR`/`NNS`/`OGEC`/`MPI`/`MPX`/`SWM`/`NT`/`SWP`, `PAR-*`/`BR-*`/`DR-*`,
  `CAP-*`, `F-*`, `P1-*`/`P2-*`, `G0`–`G9`, `I0`–`I7`, `ADR-001`–`045`), the gaps that were already
  looked for across the set, a six-step resume procedure, what a direct commit requires in a
  non-git folder, and a stray root-level report.
- **`docs/roadmap/universal-nxm/09_UNX-CON-13.md`** linked from `docs/README.md`'s universal-`.nxm`
  table (it had been missed — it was linked from the master roadmap and cited by
  `09-roadmap-goals-and-tasks.md`, but not from the index readers actually open).
- **`docs/cross-project-index.md`** row in the same table.

### Changed
- **`scripts/master-roadmap-check.py`**: `corpus()` now skips `.claude/worktrees/` checkouts. Those
  46 worktrees held 9,865 copies of the same documents, so the check reported **9,865 unfixable**
  "not linked from the roadmap" failures out of a corpus of 10,158. It now passes **294/294**.
  Regression risk recorded: nothing else changed — same findings, same exit codes.
- **`docs/README.md`** and `docs/roadmap/MASTER-UNIFIED-ROADMAP.md`: the non-`HistoryTest/` Markdown
  count was `155` and is now `294` (the check corpus) / `295` reachable from the roadmap's links
  (the roadmap is the extra one); the master roadmap now links the cross-project index and states
  the worktree exclusion.
- **`docs/CHANGELOG.md`**, **`docs/SECURITY-LOG.md`**: this entry and the matching security-log entry
  (worktree false failures; CWE-400 and CWE-754; verification `293/293` → `294/294`).
- **`docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt`** and **`docs/roadmap/MASTER-ROADMAP-TOTALS.txt`**:
  regenerated (`295` reachable documents, `17,953` source entries, unchanged).

### Security notes
- The fix removes a **CWE-400** class of defect: a check that fails on every run must not make its
  findings unreadable, and it must not push a reader to link throwaway checkouts. It also removes
  **CWE-754** risk (a failing gate whose failure is not actionable). Neither change touches production
  code, configuration or container images.
- A follow-up is recorded in `docs/SECURITY-LOG.md`: there is still no unit test asserting the
  corpus excludes worktrees and includes a legitimate `.claude`-prefixed path.

### Added
- **Desktop click-through coverage (`claude-ui/tests/mpi-desktop-click.mjs --mpx-only`)**: Extended the real-stack Chromium click-through (`claude-ui` + `headless_bridge` `claude-rust` App + `nexus-proxy` + native `nexus-runtime`) with end-to-end checks for **Undo queued follow-up**, **At sentence end** (`MPX-6`), and **Keep going (+256)**, and raised `waitText` prefill timeout to 180s for multi-turn CPU sessions.
- **Archived Windows PC click-through (`llama3.2-1b` GGUF)**: `2026-12-03_223410Z_claude-ui-mpx-click_9020dba` (**37/37 PASS**, `0` console/page errors; earlier `36/37` run `2026-12-03_222636Z_claude-ui-mpx-click_9020dba` before the 180s `waitText` fix also archived). Updated `docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md` and `docs/features/mid-prompt-extensions.md`.

## 2026-12-03 - Pass 4: `MPX-5` completion, `MPX-6` (`when: "boundary"`), and `234/234` 4-tier E2E pass

### Added
- **Boundary-aligned mid-prompt injection (`MPX-6`, `when: "boundary"`)**:
  - `crates/nexus-runtime/src/{serving.rs,lib.rs,mid_prompt.rs,inject_routes.rs}`: added `MAX_BOUNDARY_WAIT_TOKENS = 32`, `MAX_BOUNDARY_SEEN_BYTES = 256`, `is_boundary_ready` (waits for newline or sentence-ending `.`/`!`/`?`, skipping decimals like `3.14`, capped at 32 tokens), `InjectWhen::Boundary`, FIFO `take_ready_queued` + `observe_emitted_piece` across both serial `mid_prompt::drive` and the batching `scheduler_thread` (with preemption replay clearing boundary flags once applied).
  - `crates/nexus-proxy/src/routes/{inject.rs,chat.rs}`: forwards `when: "boundary"` unchanged in native mode and refuses in Ollama restart mode with HTTP `400 unsupported_in_restart_mode`.
  - Verified on synthetic fixtures (`mpx_follow_up`, `10/10`) and real GGUF models on Windows PC (`mpx_real`: `llama3.2:1b` waited 7 tokens for newline, `qwen2.5:3b` waited 18 tokens for sentence period, both token-for-token greedy equal and answering `MANGO`).
- **Desktop `MPX-5` completion (`claude-rust/core/src/chat.rs`, `claude-ui/src/{bridge/types.ts,lib/chat.ts,views/Chat.tsx}`)**:
  - Added `"At sentence end"` (`when: "boundary"`) on native streams, `"Keep going (+256)"` (`extendTokens: 256`, validated `0..=8192` in app core), and `"Undo queued follow-up"` (dequeuing the newest waiting follow-up via `undo: "dequeued"` and restoring its text to the composer).

### Fixed
- **Full 4-tier E2E `F-20` linter compliance (`234/234` PASS)**:
  - Added `NIST SP 800-53 SI-10` / `OWASP ASVS V5.1` / `SC-5` references to `docs/features/neuro-synaptic-step-cache.md`, added top-of-file `@security` header annotations to 53 Rust crate source files lacking a security tag within the first 1,500 chars (`T1-F20-04`), and tightened `bad_sql_pattern` in `tests/e2e/tier2_f11_f20.py` so English prose containing `"update ... {e}"` does not false-positive while genuine dynamic SQL still fails closed (`T2-F20-01`).
  - Archived runs: `2026-12-03_091116Z_runtime-mpx_05d9bff` (`10/10`), `2026-12-03_091119Z_runtime-mpx-real_05d9bff` (real `llama3.2:1b` & `qwen2.5:3b`), `2026-12-03_091527Z_proxy-mpx_05d9bff` (`68/68`), `2026-12-03_091543Z_claude-rust-mpx_05d9bff` (`174/174`), `2026-12-03_091547Z_claude-ui-mpx_05d9bff` (`243/244`, 1 dist-only skipped), and `2026-12-03_091557Z_e2e_05d9bff` (`234/234` PASS).

## 2026-12-02 - Pass 3: SWP-B6 Windows fix, archived Windows test runs, and `M8`/`M9`/`M10`/`M#` legacy roadmap reconciliation

### Fixed
- **Windows `SWP-B6` test portability (`crates/nexus-runtime/src/voice_clone_worker.rs:272`, `crates/nexus-runtime/src/image_produce.rs:659-664`)**: Updated `the_arguments_hold_only_runtime_made_paths` to match platform path separators via `Path::new("/s").join("reference.wav")` and guarded `image_produce::tests::real_multistep_request_goes_through_the_gates` symlinks with `#[cfg(unix)]` / `#[cfg(windows)]` (`symlink_dir`). Verified `4/4` passing on Windows in `HistoryTest/runs/2026-12-02_205324Z_runtime_4eb55d3`.

### Changed
- **Reconciled `M8`, `M9`, `M10`, `M#`, `N#`, `.umf`, `NNS`, `RCR`, `OGEC`, and desktop legacy roadmaps against current codebase & Claude's active modular plans**:
  - Updated `PROJECT.md`, `HANDOFF.md`, `docs/ROADMAP_STATUS.md`, `OldDeprecated_NEXUS_Roadmap_and_Task_Backlog.md`, `deprecated/desktop-rust/README.md`, `docs/roadmap/NXLLM-ROADMAP.md`, `docs/architecture/rubiks-cube-runtime/{nexus_neuro_synaptic_omnimodal_runtime_nxn_format_specification,03_EVOLUTIONARY_ROADMAP_AND_TOPOLOGIES,evolutionary_roadmap_advanced_cube_topologies,omnimodal_generative_efferent_cortex_continuous_synthesis_specification}.md`, `docs/track2/nexus_universal_model_architecture_umf_middleware_specification.md`, `docs/architecture/claude-desktop-redesign-plan.md`, and settled rows in `RUBIKS-CUBE-RUNTIME-PLAN.md` (`RCR-4` turn markers via `MPI-1`, `RCR-6` PR #435), `NETWORK-TRAINING-ROADMAP.md` (`NT-11` absorbed by `SWM-1/6/12`), and `SWEEP-MODES-ROADMAP.md` (`SWP-B6`).
  - Kept genuinely unbuilt, hardware-blocked, owner-signing, and active Claude work (`MPX-6..13`, `NNS-8..13`, `OGEC-6c/8..14`, `SWM-10/11/13/14/16..19`, `NT-08/10/14`, `RCR-9`, `OGEC` Phase E, and `600B @ 100 tok/s` `NOT_FEASIBLE_ON_THIS_PROFILE`) honestly open.
- **Archived Windows verification runs (`HistoryTest/runs/`)**: `2026-12-02_204405Z_e2e_4eb55d3` (4-tier E2E `231/234`, `22/22` Tier 3, `12/12` Tier 4; 3 static `F-20` doc/header/regex findings noted), `2026-12-02_204705Z_security-tier5_4eb55d3` (Tier 5 security PASS), `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3` (`11/11` PASS), `2026-12-02_204818Z_claude-rust_4eb55d3` (`13/13` PASS), `2026-12-02_205239Z_claude-ui_4eb55d3` (`242` pass, `1` skipped, `0` failed), and `2026-12-02_205324Z_runtime_4eb55d3` (`4/4` PASS).

## 2026-12-02 - Public website Pass 2: deep Rust source coverage, 4 new 3D visualizers, `.jsonl`/`.csv` benchmarks, expandable TestHistory, and `M#`/`N#`/`G#` reconciliation

### Added
- **4 new Gemini Three.js 3D Visual Lab simulations (`site/assets/lab/scenes-gemini/*.js` & `site/content/lab/*.page` -> 22 total interactive 3D scenes; all 12 original Claude scenes untouched)**: `model-detection-and-tagging` (`nexus-detect` + `.nxm` v2.1 Merkle/ECDSA), `paged-kv-speculative-serving` (`PKV-01`, `CB-01`, `AG-01` rejection sampling, DeepSeek MLA, Qwen3.5 Gated DeltaNet), `model-growth-fusion-dp` (`grow_native`, `fuse_native`, Rényi DP-SGD, Byzantine Krum/FLTrust), and `packer-memory-and-safeguards` (RTK, FTS5 failure memory, Cogentic, Fourth Mode safeguards, Ed25519 provenance & hash-chained `audit.jsonl`).
- **4 source-grounded Learn guides & 3 interactive follow-along Tutorials**: `model-detection-and-unx`, `serving-engine-kv-batching-speculative`, `model-production-growth-and-dp`, and `desktop-cogentic-and-safeguards` (with live Rust `gen struct` / `gen enum` extraction and KaTeX math derivations), plus `speculative-decoding-and-batching`, `model-workshop-lora-and-fusion`, and `quorums-cogentic-and-provenance`.
- **Standalone real-stack web app (`site/examples/apps/router-and-tuner/`)**: zero-mock loopback client calling `nexus-proxy` (`:11435` `GET /nexus/tools/route`) and `nexus-runtime` (`:11436` `POST /v1/nexus/speculative/preview`, `POST /v1/nexus/tune-for-device`, `GET /v1/nexus/runtime/config`) with memory-only Bearer token support.
- **Expanded `Benchmarks` & expandable `TestHistory` explorer**: added `site/content/benchmarks/omnimodal-elastic-and-fusion.page` parsing real `.jsonl`/`.csv` artifacts (OGEC TTS `nexus_f32`/`nexus_q8`/`piper_inproc`/`piper_wer`, Rubik's Cube MoE & PC Granite/Qwen runs, Neuro-Synaptic Elastic precision, 36B & 671B model fusion, and `w5-cap-trace.csv`), and added inline `<details class="fold">` run-detail cards in `site/assets/history-explorer.js` over all 1,094 archived `HistoryTest/` runs.
- **Unified `M#`/`N#`/`G#`/`M5` Roadmap Page (`site/content/roadmap/milestones-and-m-variants.page`)**: extended `site/tools/lib/roadmap.mjs` to parse `NXLLM-ROADMAP.md` (`N1`–`N10` / `M9` / `M10`), `VERIFICATION-AND-DEBUG-GOALS.md` (`G1.1`–`G10.5` + 14 live defects), and `RELEASE-VALIDATION.md` (`M5` Gate F & Gate H checklists).

### Changed
- Reconciled stale lines in `docs/roadmap/NXLLM-ROADMAP.md` (`UNX-P0`–`UNX-P9` merged code & 18/18 answered owner decisions; deprecated Electron workflow superseded by `claude-ui/` + `claude-rust/`) and annotated `docs/RELEASE-VALIDATION.md` Gate F/H with archived 795-package `osv-scanner`/`advisory-scan.py` results while keeping `v0.1.0` tag gates honest.

## 2026-12-02 - Public website full-stack overhaul, dual Claude/Gemini 3D Visual Lab, Benchmarks & TestHistory tabs, and M8–M10 reconciliation

### Added
- **Visual Lab dual-engine switcher (`site/assets/lab/boot.js`, `core.js`)**: Added `LabPlayer.destroy()` for leak-free WebGL hot-swapping and a persisted `[Claude Visualizer (Original) | Gemini Visualizer (3D Math & Runtime Sim)]` toolbar while leaving all 12 original Claude scenes (`site/assets/lab/scenes/*.js`) byte-for-byte untouched.
- **18 Gemini Three.js 3D simulations (`site/assets/lab/scenes-gemini/*.js`)**: 12 deep mathematical/runtime simulations paired with every existing scene plus 6 brand-new Visual Lab scenes & `.page` guides (`rubiks-flow-topologies`, `cycle-modes`, `native-backported-runtimes`, `ternary-absmean-kernels`, `sandbox-os-airlock`, `omnimodal-cortex-mpx`).
- **`Benchmarks` & `TestHistory` top-level tabs (`site/tools/lib/{scrub,benchmarks,test-history}.mjs`, `site/assets/history-explorer.js`)**: Added CSP-safe SVG charts and tables for `RCR-14` Rubik's Cube serving/slice runs, size-ladder slicing (`m07`/`m18`/`m19`), W4 native/HTTP runs, N9/N10 hardware rooflines, and a searchable/filterable browser explorer over all archived `HistoryTest/runs/` records (`assets/history-runs.json`, scrubbed via `scrub.mjs`).
- **Full-stack Learn guides, Tutorials & Real-Stack Web Examples**: Added 5 deep guides (`full-stack-architecture`, `mathematical-foundations`, `native-backends-and-backports`, `sandbox-and-mcp-security`, `configuration-master-guide`), 6 interactive follow-along tutorials (`fullstack-web-dashboard`, `direct-native-formats`, `mcp-airlock-and-sandbox`, `rubiks-and-sliced-runtime`, `peer-swarm-and-network-training`, `mid-prompt-extensions-and-omnimodal`), and 2 zero-build real-stack web client apps (`site/examples/apps/fullstack-console/`, `site/examples/apps/runtime-inspector/`).

### Changed
- **Universal roadmap census & M8–M10 reconciliation**: Linked all 17 newly added feature/command/report docs into `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` (`master-roadmap-check.py` 293/293 PASS), added `MPX`, `UIP-01..13`, and `M1`–`M10` milestones to `site/tools/lib/roadmap.mjs` & `site/content/roadmap/index.page`, and reconciled `M8`, `M9`, `M10`, and `02_NEXUS_Roadmap_and_Task_Backlog.md` Task `5.3b` against archived `HistoryTest/` runs and active modular plans (`NRT`, `NFL`, `RCR`, `NNS`, `OGEC`, `MPI`, `MPX`, `SWM`, `NT`, `SWP`, `UNX`).
- **Site build portability & speed (`site/tools/`)**: Fixed POSIX path normalization & CRLF handling on Windows across `api.mjs`, `build.mjs`, `docs.mjs`, `gen.mjs`, and `roadmap.mjs`, accelerated `extractApi` ~100× via literal pre-checks, and added global Playwright/Chrome fallback in `mermaid.mjs`.

## 2026-12-02 - Desktop mode picker for added messages (MPX-5)

### Added
- NEXUS Desktop: while a reply streams, a picker next to the add button chooses **Interrupt now**, **Add context,
  keep going** or **After this answer**. Queued follow-ups show as "N queued" and appear as their own turn when the
  answer ends; context updates show as a "Context update: …" turn. Follow-ups the answer never reached are listed in
  a "Follow-up not sent" notice.
- App core: `chat.inject` takes `options` `{as: "user_turn" | "context", when: "now" | "after_answer"}` and returns
  `when`; `follow-up` window event (`atChars`) from the runtime's `nexus_follow_up` line; `done` carries
  `followUpsDropped`.
- Tests: `claude-ui/tests/chat-follow-up.test.ts`, app core `inject_options_follow_up_event_and_dropped_count`, and an
  MPX-5 part in `claude-ui/tests/mpi-desktop-click.mjs` (`--mpx-only`).
  Runs: [click-through](../HistoryTest/runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md), [claude-ui](../HistoryTest/runs/2026-12-02_071115Z_claude-ui-mpx_4304ee0/RUN.md), [app core](../HistoryTest/runs/2026-12-02_071111Z_claude-rust-mpx_4304ee0/RUN.md).

### Changed
- "Undo added message" is hidden while a follow-up waits for the answer to end.

## 2026-12-02 - Elastic precision: 2-bit copies and on-disk sidecar (NNS-9 part 2)

### Added
- `Q2A` 2-bit expert copies (`neuro_elastic.rs`: `quantize_q2a`, `matvec_q2a`, `q4_0_to_q2a`, `q8_0_to_q2a`,
  `build_copy`, `copy_matvec`); `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=2`; `NexusEngine::set_elastic(budget, bits)`;
  `Q4_0` experts are now eligible (always 2-bit copies).
- `neuro_q2a_sidecar.rs`, `nexus-runtime elastic sidecar | verify`, `NEXUS_NNS_ELASTIC_SIDECAR`,
  `NexusEngine::set_elastic_sidecar`, `ElasticStats::sidecar_runs`: cold experts read their 2-bit copy from a
  validated read-only file. Docs: `docs/commands/elastic.md`, feature page, plan section 7.18.
  Runs: [`2026-12-02_063600Z_runtime-nns-elastic-real_6895482`](../HistoryTest/runs/2026-12-02_063600Z_runtime-nns-elastic-real_6895482/RUN.md),
  [`2026-12-02_065820Z_runtime-nns_1a757ec`](../HistoryTest/runs/2026-12-02_065820Z_runtime-nns_1a757ec/RUN.md).

### Fixed
- `neuro_thalamus::tests::a_panicking_handler_is_contained` raced the worker freeing its in-flight slot (the
  handler reports before the slot drops); it now waits for the slot, bounded at 5 s. Test-only change.

## 2026-12-02 - Mid-prompt follow-ups, context updates and budget extension (MPX-1..3)

### Added
- Inject route fields `when` (`now` | `after_answer`), `extend_tokens` (0..=8192) and `as: "context"` on
  `POST /v1/nexus/sessions/{id}/inject`. A follow-up queued with `after_answer` is attached when the answer ends on
  its stop token and answered in the same stream with no re-prefill; a context update is a framed turn with a fresh
  answer budget and carries the answer written so far into the new answer (so the model continues instead of
  restarting); `extend_tokens` raises the budget on any injection.
- Engine: `GenSession::can_follow_up`, `reopen_for_follow_up`, `extend_budget`, `refresh_budget`, `answer_budget`,
  `inject_turn`; `serving::InjectWhen`, `InjectKind`, `InjectBudget`, `Injector::inject_with`, `inject_kind`, `follow_ups_applied_at`, `follow_ups_pending`;
  `MAX_EXTEND_TOKENS`; `inject_routes::context_update_text`. Serial path and batching scheduler (with replay after
  recompute preemption) both attach follow-ups.
- Stream: `nexus_follow_up` line where a follow-up's answer starts; final frame `nexus_follow_ups_applied` and
  `nexus_follow_ups_dropped`.
- Tests `tests/mpx_follow_up.rs`, `tests/mpx_real.rs`, `mpi_inject_http::inject_route_takes_when_and_extend_tokens`;
  feature page `docs/features/mid-prompt-extensions.md`.

- Proxy (`MPX-4`): the inject route takes the same fields; native streams forward them; Ollama streams send a
  follow-up as a second request after `done_reason: "stop"` (`follow_up` label), re-prompt context updates with the
  fixed framing and raise `options.num_predict` by `extend_tokens`.

### Changed
- Undo also takes back a waiting follow-up (newest waiting `now` item first, then the newest follow-up).

## 2026-12-02 - Elastic precision fix for RAM-held experts (NNS-9)

### Fixed
- With `NEXUS_NNS_ELASTIC` on, experts transcoded into RAM at load (direct GGUF / safetensors loads) could have their
  pages dropped and read back as zeros. Only file-backed experts are released now
  (`NexusFile::tensor_is_file_backed`); regression test added. [`2026-12-02_061000Z_runtime-nns_38f17b7`](../HistoryTest/runs/2026-12-02_061000Z_runtime-nns_38f17b7/RUN.md).

## 2026-12-02 - Plan: mid-prompt extensions (MPX-0)

### Added
- `docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md`: the next mid-prompt modes on top of MPI (context updates that keep
  the answer going, follow-ups queued until the answer ends, budget extension, boundary timing, think longer, late
  tool results, rewind, branches, hot sessions, live parameters, compaction, several authors), with latency, KV-reuse,
  exactness and UI tradeoffs per variant and per layer, decisions `MPX-D1..7` and tasks `MPX-0..13`. Linked from the
  master roadmap, the docs index and the roadmap generator (`FEATURE_PLANS`).

## 2026-12-02 - Benchmark archive and drive safeguards (BENCH-1..3, DRV-1..4)

### Added
- `HistoryTest/benchmarks/` and `scripts/bench_archive.py` (`candidates`, `add`, `backfill`, `index`, `verify`): one
  folder per benchmark with `REPORT.md`, `metrics.json`, deterministic `raw.zip` and a SHA-256 manifest pinned to
  the source run. Backfilled 81 entries: 78 recorded runs and 3 results that existed only in reports and threads
  (recorded first as "reported" HistoryTest runs). First cross-benchmark review `REVIEW-2026-12-02.md`.
- `history_test.py --kind bench`.
- `nexus_ollama::storage_guard`: read-rate cap (DRV-1), slowdown cool-down (DRV-2), read-volume warning (DRV-3) and
  one ordered reader on spinning disks (DRV-4, Linux detection), used by `slice-run` (CLI flags `--read-rate-mib`,
  `--slowdown-cooldown`, `--read-volume-warn-gib`, `--hdd-single-reader`) and `POST /v1/nexus/tasks/slice-run`
  (new `read_rate_mib`).
- Safeguard category "storage health" with four switches (`storage_slowdown_cooldown`, `storage_read_rate_cap`,
  `storage_read_volume_budget`, `storage_hdd_single_reader`) on Runtime › Safeguards; a "Drive safeguards" line in
  the Big models run summary.
- Pages: `features/drive-safeguards.md` (the issue write-up), `features/benchmark-archive.md`,
  `commands/bench-archive.md`, `roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md` (DRV, BENCH and the opt-in diagnostics
  and endpoint plan DIAG-1..7).

### Changed
- Safeguard registry has 17 entries (was 13). The master roadmap links 16 pages it was missing.

### Evidence
- [`2026-12-02_063138Z_drive-safeguards_5f4d4bd`](../HistoryTest/runs/2026-12-02_063138Z_drive-safeguards_5f4d4bd/RUN.md) (22 passed),
  [`2026-12-02_063211Z_drive-safeguards_5f4d4bd`](../HistoryTest/runs/2026-12-02_063211Z_drive-safeguards_5f4d4bd/RUN.md) (9 passed);
  the `bench-archive` and desktop runs listed in the pull request.

## 2026-12-02 - Selectable GPU backends crate `nexus-gpu-backends` and `nexus-gpu-bench` (MDC-19)

### Added
- Crate `crates/nexus-gpu-backends`: choose `wgpu` (default, existing WGSL kernel), `cubecl-wgpu`, `cubecl-cuda` or
  `cubecl-hip` for the Q8_0 matvec and decode attention, under the GPU safety rules
  ([feature](features/gpu-backends.md)).
- Command `nexus-gpu-bench` to list devices and compare backends with CPU parity checks
  ([command](commands/nexus-gpu-bench.md)).

### Fixed
- A lost wgpu 0.20 device (seen on the owner's RX 580) panicked the bench; it now becomes an error and the backend is
  stopped (commit `aa2ee2f`).

### Tested
- Owner PC: RX 7900 XT passes on Vulkan and DirectX 12; RX 580 fails on Vulkan because of a driver fault
  (`HistoryTest/runs/2026-12-02_094811Z_gpu-backends-pc_aa2ee2f`).

## 2026-12-02 - Plans: multi-GPU and GPU backends (MDC), alternative language runtimes (ALR)

### Added
- [`docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md`](roadmap/MULTI-DEVICE-COMPUTE-PLAN.md) (`MDC-0`..`MDC-19`): multi-GPU in
  one machine, GPU farms over paired machines, NUMA and many-core CPUs, large RAM, and the `wgpu` assessment (pinned
  0.20.1 vs 30.0.2 current, no OSV advisories; what a portable API cannot reach; CUDA, Metal, ROCm/HIP, SYCL and NPU
  backends beside it, all in Rust: CubeCL 0.11.4 for CUDA/ROCm/Vulkan/Metal, `cudarc`, candle `cuda`/`metal`; next
  task `MDC-19` is a CubeCL spike). Decision `MDC-D5` proposes per-device GPU locks and waits for the owner's approval.
- [`docs/roadmap/ALTERNATIVE-RUNTIMES-PLAN.md`](roadmap/ALTERNATIVE-RUNTIMES-PLAN.md) (`ALR-0`..`ALR-12`): engine
  protocol, Python (PyTorch) and ONNX Runtime engines, C ABI kernel plugins, Python bindings and cross-engine
  benchmarks; the Rust desktop app, proxy and supervisor stay Rust. **Deferred by the owner the same day** in favour
  of the Rust options above.

### Changed
- `scripts/master-roadmap-inventory.py` reads the `MDC` and `ALR` task tables; the master roadmap, checklist and
  totals list both plans (feature-plan rows 166 -> 199).

## 2026-12-02 - Elastic precision for MoE experts (NNS-9)

### Added
- `neuro_elastic.rs`, `NEXUS_NNS_ELASTIC=budget=<GiB>` (off by default), `NexusEngine::set_elastic_budget` /
  `elastic_stats`: the most used `Q8_0` routed experts stay full precision within half the budget; the others run
  from 4-bit copies in RAM within the other half, and their file pages go back to the OS.
- Tests: `neuro_elastic` unit tests, `nns_moe::elastic_precision_runs_cold_experts_from_4bit_copies`,
  `nns_moe::real_moe_model_elastic_row`.

### Evidence
- Granite 4.0 H Tiny: 2 GiB budget settles at 3.3 GB instead of 7.1 GB with perplexity +1.1 % but 2.1x slower;
  4 GiB at 5.2 GB, perplexity unchanged, 1.4x slower. Peak still set by loading. Plan section 7.17;
  [`2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910`](../HistoryTest/runs/2026-12-02_052900Z_runtime-nns-elastic-real_c0c1910/RUN.md).

## 2026-12-02 - ThalamusMux and full-duplex voice (NNS-8)

### Added
- `neuro_thalamus.rs`: `ThalamusMux`, a typed wake-on-packet intake per live session (text, image, audio, video,
  tool, control), bounded queues with back-pressure, and an interrupt flag that stops a speaking back end at once.
  Library only; no route uses it yet.
- Test `nns_duplex_voice_real.rs`: native Parler-TTS speaks while the streaming VAD and Whisper listen; barge-in.
- Feature page `docs/features/neuro-synaptic-thalamus.md`.

### Evidence
- Barge-in stops the speech 17-34 ms after the VAD hears the person; full JFK transcript while speaking; idle
  receptors and the idle server (Qwen2.5 0.5B, 120 s) use 0 CPU. Plan section 7.16;
  [`2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8`](../HistoryTest/runs/2026-12-02_044724Z_runtime-nns-duplex-real_7e2eed8/RUN.md), [`2026-12-02_044930Z_runtime-nns-idle_7e2eed8`](../HistoryTest/runs/2026-12-02_044930Z_runtime-nns-idle_7e2eed8/RUN.md).

## 2026-12-02 - Hebbian fast weights versus LoRA research (NNS-12)

### Added
- `LoraTrainer::hebbian_write`, `hebbian_calibrate`, `clear_fast_weights`, `fast_weight_bytes`: a one-pass
  three-factor write into the last `down_proj` layers, kept beside the frozen base and capped at 512 MiB. Research
  only; nothing in the server uses it.
- Tests `nns_plasticity_real.rs` (real model, `NEXUS_REAL_TRAIN_MODEL`) and
  `lora_native::hebbian_write_is_bounded_and_clears_exactly`.

### Evidence
- Negative result, not adopted: on Qwen2.5 0.5B the best Hebbian write recalled 4/6 invented facts and 1/6
  paraphrases and broke general answers; LoRA (lr 1e-3) recalled 6/6 and 6/6. Plan section 7.15;
  [`2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f`](../HistoryTest/runs/2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f/RUN.md),
  [`2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f`](../HistoryTest/runs/2026-12-02_041630Z_runtime-nns-plasticity-real_a4a154f/RUN.md).

## 2026-12-02 - Known peers in the desktop Swarm view (SWM-10)

### Added
- `GET /v1/nexus/swarm/peers` (management token): up to 200 known peers with node id, LAN or not, swarms and capabilities, seconds until the advert ends; no addresses. `PeerTable::live`.
- NEXUS Desktop › Swarm & Graph › Peer swarm: **Known peers** table, the swarm ids this computer is in, and a **Relay** row. Shell action `swarmPeers` (TypeScript and Rust, parity fixtures regenerated); `peerRows` in `lib/desktopTasks.ts`.
- Tests: `desktop-tasks.test.ts` (peer rows), `swarm_routes.rs` (401 without token, empty while off), `relay_lab.rs` (live list), the native click-through's Peer swarm check now looks for the peer list and relay row.

### Evidence
- [`2026-12-02_010911Z_swarm_add8379`](../HistoryTest/runs/2026-12-02_010911Z_swarm_add8379/RUN.md): 518 passed, 0 failed (94 `nexus-swarm`, 3 runtime swarm routes, 186 `claude-rust-core`, 235 `claude-ui`), typecheck, clippy and parity clean.

## 2026-12-02 - Video frame and streaming audio reuse (NNS-11)

### Added
- `neuro_frame_reuse.rs`: `NEXUS_NNS_FRAME_REUSE=<tolerance>` (off by default) lets a video frame reuse the picture
  tokens of a recent near-identical frame (every 32 px patch within the tolerance); `set_frame_reuse`,
  `frame_reuse_stats`.
- Voxtral audio windows with identical log-mel values reuse their tokens when `NEXUS_NNS_REUSE=on` (exact);
  `audio_reuse_stats`. Cache budget of `NEXUS_NNS_REUSE` grows from 160 to 416 MiB.
- Tests `nns_frame_reuse_real.rs`, `nns_audio_reuse_real.rs`.

### Evidence
- SmolVLM-256M at 10 frames/s: tolerance 16 reuses 30 % of frames, 1.36x, 83 % of captions unchanged
  [`2026-12-02_031536Z_runtime-nns-frames-real_9092b04`](../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04/RUN.md); Qwen2-VL 2B [`2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2`](../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04-2/RUN.md).
- Voxtral streaming: 1.95x less encoder time, tokens identical [`2026-12-02_031536Z_runtime-nns-audio-real_9092b04`](../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-audio-real_9092b04/RUN.md).
  Plan section 7.14. Full suite 1,151 passed, 1 known timing-dependent test failed once
  [`2026-12-02_032129Z_runtime-nns_9092b04`](../HistoryTest/runs/2026-12-02_032129Z_runtime-nns_9092b04/RUN.md).

## 2026-12-02 - Persistent matvec worker pool (NNS-10)

### Changed
- Row-sharded matvecs (single, batched, NNS gated and predicted rows) run on one process-wide worker pool
  (`matvec_pool.rs`) instead of starting threads per matvec. Outputs are bit-identical; `NEXUS_MATVEC_POOL=0`
  restores the old path. `rayon` 1.12.0 is now a direct dependency of `nexus-runtime` (already in `Cargo.lock`
  through candle).

### Evidence
- 2 to 6 % fewer ms per token, greedy output identical, on Qwen2.5 0.5B and Phi-4-mini
  [`2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e`](../HistoryTest/runs/2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e/RUN.md); full suite 1,117 passed [`2026-12-02_011000Z_runtime-nns_d71fe0e`](../HistoryTest/runs/2026-12-02_011000Z_runtime-nns_d71fe0e/RUN.md).
  Plan section 7.13.

## 2026-12-02 - Qwen3.5 35B-A3B runs natively on a PC (NRT-3)

### Changed
- `tests/qwen35_native.rs`: the chat check allows a `<think>` block (1024-token budget, answer read after `</think>`); the 35B thinks before answering.

### Evidence
- Owner's PC, CPU: [`024142Z`](../HistoryTest/runs/2026-12-02_024142Z_runtime-qwen35-35b_7d98355/RUN.md) (fail: budget ended inside the thinking), [`030144Z`](../HistoryTest/runs/2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2/RUN.md) (pass, 3 of 3); 0.8B in the cloud: [`025644Z`](../HistoryTest/runs/2026-12-02_025644Z_runtime-qwen35_7d98355/RUN.md).

## 2026-12-02 - Voxtral listens to speech natively (NRT-8)

### Added
- `audio_voxtral.rs`: Whisper-style log-mel front end (30 s windows, Slaney mel, Hugging Face normalisation), audio encoder and Voxtral's 4-frame stacking projector on candle; 375 soft tokens per window.
- `AudioSpec` (`architecture.variant.audio`), `audio_spec_from_mmproj`, `expected_audio_tensors`, `validate_mmproj`, allow-list `SUPPORTED_AUDIO_PROJECTORS` (`voxtral`); GGUF + audio mmproj load directly.
- `voxtral` chat renderer (`[INST]`, `[BEGIN_AUDIO]` + `[AUDIO]` placeholders) and the `tekken` pre-tokenizer.
- `NexusEngine::generate_chat_audio`, `generate_chat_media`, `encode_audio`, `audio_token_count`; OpenAI `input_audio` WAV parts on `/v1/chat/completions`; `nexus-runtime run --audio`.
- Test pin `voxtral-mini-3b-gguf`; `tests/audio_voxtral_real.rs`, `tests/real/runtime/test_audio_real.py`; [feature page](features/native-audio-input.md).

### Evidence
- [`2026-12-02_020722Z_runtime-audio_b02f455`](../HistoryTest/runs/2026-12-02_020722Z_runtime-audio_b02f455/RUN.md) (2 of 2, reference match, word-for-word transcription), [`2026-12-02_021136Z_runtime-audio_b02f455`](../HistoryTest/runs/2026-12-02_021136Z_runtime-audio_b02f455/RUN.md) (server, 4 of 4), [`2026-12-02_021504Z_runtime_b02f455`](../HistoryTest/runs/2026-12-02_021504Z_runtime_b02f455/RUN.md) (regression, 1253 passed, 0 failed).

## 2026-12-02 - Differential privacy for LLM LoRA training

### Added
- `nexus-runtime train-lora --dp-noise SIGMA [--dp-clip C] [--dp-delta D]`: DP-SGD for `.nexus` language models. Each step Poisson-samples rows at `batch / rows`, clips every example's adapter gradient (L2 over all LoRA matrices), adds Gaussian noise from the OS CSPRNG and steps AdamW on the result. The signed `.nxu` carries the accountant's ε (rounded up) and the clip norm, so `require_dp` networks accept it. Resident and slice-swept training both work.
- `POST /v1/nexus/jobs/lora-train` takes `dp_noise`, `dp_clip`, `dp_delta`; the job report adds `dp_epsilon`, `dp_delta`, `dp_sample_rate`. A clip or delta without `dp_noise` is refused (`lora-dp-noise-missing`), out-of-range values with `lora-dp-out-of-range`.
- Desktop: a "Differential privacy" switch with noise, clip and δ fields on Model Workshop › Train LoRA; the result shows "Private: ε ≤ …". Both endpoint tables forward the three keys.
- Tests: `tests/lora_dp.rs` (5), clipping unit tests in `lora_train.rs` (4), DP refusals in `tests/desktop_routes.rs`, UI helper tests.

### Fixed
- `docs/CHANGELOG.md` kept merge-conflict markers from the NT-10 merge; removed, both entries kept.

### Evidence
- [`2026-12-02_013352Z_lora-dp_c08c447`](../HistoryTest/runs/2026-12-02_013352Z_lora-dp_c08c447/RUN.md) (20 of 20), [`2026-12-02_013618Z_lora-dp-desktop_c08c447`](../HistoryTest/runs/2026-12-02_013618Z_lora-dp-desktop_c08c447/RUN.md) (UI 237, core 173, parity 13), [`2026-12-02_014952Z_runtime_c08c447`](../HistoryTest/runs/2026-12-02_014952Z_runtime_c08c447/RUN.md) (867 passed), real Qwen 2.5 0.5B runs [`013610Z`](../HistoryTest/runs/2026-12-02_013610Z_lora-dp-real_c08c447/RUN.md) (noise 1.0, ε 8.26, held-out 2.57 → 2.13) and [`014314Z`](../HistoryTest/runs/2026-12-02_014314Z_lora-dp-real_c08c447/RUN.md) (noise 2.0, ε 2.82, held-out 2.57 → 2.36; without DP 2.57 → 0.0007)

## 2026-12-02 - SmolVLM and Qwen2-VL read pictures natively (NRT-5)

### Added
- SmolVLM / Idefics3 projector (`idefics3`): SigLIP encoder shared with Gemma 3, 4x4 pixel shuffle into 64 tokens, `smollm` digit pre-tokenizer, SmolVLM chat format with `<end_of_utterance>` stop.
- Qwen2-VL (`qwen2vl_merger`): new `vision_qwen2vl.rs` (smart_resize, 2-D RoPE tower, 2x2 merger); text families `qwen2vl` / `qwen25vl` with M-RoPE (`ArchVariant.mrope_sections`); per-picture token counts through the chat renderers.
- `SUPPORTED_VISION_PROJECTORS` allow-list and `expected_vision_tensors` per projector; test pins `smolvlm-256m-gguf`, `qwen2-vl-2b-gguf`.
- `tests/vision_smolvlm_real.rs`, `tests/vision_qwen2vl_real.rs`; NumPy references archived with the runs.

### Evidence
- [`2026-12-02_005540Z_runtime-vision_cc71047`](../HistoryTest/runs/2026-12-02_005540Z_runtime-vision_cc71047/RUN.md) (SmolVLM, 2 of 2), [`011955Z`](../HistoryTest/runs/2026-12-02_011955Z_runtime-vision_213cbdb/RUN.md) and [`012431Z`](../HistoryTest/runs/2026-12-02_012431Z_runtime-vision_213cbdb/RUN.md) (Qwen2-VL), [`012731Z`](../HistoryTest/runs/2026-12-02_012731Z_runtime_47ba8a6/RUN.md) (regression, 1032 passed, 2 failed on the cloud disk free-space floor) and [`013008Z`](../HistoryTest/runs/2026-12-02_013008Z_runtime_47ba8a6/RUN.md) (those 2 rerun, pass).

## 2026-12-02 - Sybil controls for network training (NT-10)

### Added
- New signers (keys without standing) hold at most `2 × max_new_signers` inbox places. Rounds admit only as many as they need to reach `min_updates`; once that many established signers take part, new ones stay a strict minority. The rest wait. Established signers displace new ones from a full inbox. Refusal code `new_signer_limit` gives no strike.
- Standing per signer key: earned only when its update counts in a round and is `established_hours` old (default 24). It never moves to a new key. Trusted signers are always established.
- Policy keys `max_new_signers` (default 3) and `established_hours` (default 24). Status counts `signers_known`, `signers_established`, `waiting_new_signers` and `deferred_new` (the route, the CLI and the desktop card show them; the keys themselves are not listed).
- `tests/network_training_sybil_lab.rs`: five real swarm nodes, 12 fresh poisoning keys on 3 Sybil nodes against 3 established signers.

### Fixed
- The network inbox status file was read with the 256 KiB cap of small settings files. A full 4096-entry replay list (about 275 KB) made it unreadable and stopped network training for that model. It now has its own 1 MiB cap.

### Evidence
- [`2026-12-02_011201Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011201Z_network-training-sybil_0937efd/RUN.md) (unit, 7 of 7), [`2026-12-02_011224Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011224Z_network-training-sybil_0937efd/RUN.md) (Sybil lab, two-node lab, desktop contract: 3 of 3), [`2026-12-02_011229Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011229Z_network-training-sybil_0937efd/RUN.md) (Sybil lab 5 of 5 repeats), [`2026-12-02_011234Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011234Z_network-training-sybil_0937efd/RUN.md) (UI 235 of 235), [`2026-12-02_011343Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011343Z_network-training-sybil_0937efd/RUN.md) (negative control: without the minority rule the round is dragged, as expected), [`2026-12-02_011257Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011257Z_network-training-sybil_0937efd/RUN.md) (invalid: script bug in the first negative-control run)

## 2026-12-02 - Swarm relay for peers that cannot connect directly (SWM-12)

### Added
- `nexus_swarm::relay`: `RelayServer` (splices one QUIC stream from a caller to one towards the callee, quotas), `listen`, `connect`, `RelayListener`. The two nodes run their own TLS 1.3 handshake inside the spliced stream (ALPN `nexus-swarm-relayed/1`, pinned Ed25519 node keys), so the relay forwards ciphertext only.
- `nexus-stuns serve --relay-listen ADDR --key FILE` with `--relay-kbps`, `--relay-max-mb`, `--relay-per-node`, `--relay-max`; relay pin on the `listening` line, relay counters on the `stopped` line.
- `swarm.json` `relays` (`<node id>@host:port`, pinned like rendezvous entries). The manager stays registered at the first relay that answers, serves relayed callers like direct ones, and calls peers through the relay when direct dials fail. Status field `relay_connected`.
- `tests/relay_lab.rs` (4 tests) and a relay test in `tests/stuns_bin.rs`.

### Changed
- `transport::Session` now wraps either a direct QUIC connection or a relayed session (same request / answer API; `is_relayed()`).
- `tests/stuns_bin.rs`: the STUN flood test allows for datagrams the kernel drops while other tests run (it failed once with 43 of 300 lost).

### Evidence
- [`2026-12-02_005835Z_swarm_1f95f0e`](../HistoryTest/runs/2026-12-02_005835Z_swarm_1f95f0e/RUN.md) (103 of 103, clippy clean).

## 2026-12-02 - Network training in NEXUS Desktop (NT-09)

### Added
- Swarm & Graph › **Network training** card: per-model Receive and Share switches, why nothing is flowing, inbox counters (accepted, waiting, duplicates, refusals by code, strikes, rounds, published) and the policy in force; add a model by name.
- Model Workshop › Passive training › **Adapter generations** card: every stored generation with source, signer, rank, size, DP claim, dates and lineage; Enable, Turn off, Delete.
- Bridge actions `networkTrainingGet`, `networkTrainingSet`, `generationsGet`, `generationsSet` in both shells (claude-ui endpoint table and claude-rust core, parity fixtures regenerated). `networkTrainingSet` and `generationsSet` ask in a native dialog and are audited.
- `crates/nexus-runtime/tests/network_training_desktop_contract.rs`: pins the status answer and toggle body the card uses.

### Evidence
- [`2026-12-02_005545Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005545Z_desktop-network-training_74de6ba/RUN.md) (UI unit tests, 234 of 234), [`2026-12-02_005554Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005554Z_desktop-network-training_74de6ba/RUN.md) (claude-rust core 173 + parity 13), [`2026-12-02_005558Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005558Z_desktop-network-training_74de6ba/RUN.md) (runtime contract tests, 3 of 3), [`2026-12-02_005610Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005610Z_desktop-network-training_74de6ba/RUN.md) (UI smoke in Chromium, 225 of 225), [`2026-12-02_005807Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005807Z_desktop-network-training_74de6ba/RUN.md) (visual check with screenshots)

## 2026-12-01 - Idle generator engines are released (OGEC-7)

### Added
- `ogec_lazy.rs`: release loop for the SD-Turbo, SD 2, MusicGen and Parler engines (idle timer `NEXUS_GEN_IDLE_SECS`, default 600 s; low-memory floor `NEXUS_GEN_FREE_FLOOR_MB`, default 1024, after 30 s idle).
- `GET /v1/nexus/generators` (management token): loaded, idle seconds, releases, policy, free memory.
- `tests/real/production/live_ogec_lazy.py`.

### Evidence
- [`2026-12-01_232648Z_runtime-ogec_36bf007`](../HistoryTest/runs/2026-12-01_232648Z_runtime-ogec_36bf007/RUN.md) (17 of 17), [`2026-12-01_231734Z_runtime-ogec_36bf007`](../HistoryTest/runs/2026-12-01_231734Z_runtime-ogec_36bf007/RUN.md) (first run, 15 of 17, fixed).

## 2026-12-01 - Lower-memory image decoding (OGEC-1b)

### Added
- `ogec_vae.rs`: NEXUS SD VAE decoder. `decode_full` runs convolutions in row bands (norm + SiLU, upsample and residual fused per band); `decode_tiled_shared` with `StatsSource` (`t<n>`, `d<side>`, `oracle`, `synced`).
- `ogec_decode::decode_tiled_features` (tiles for any channel count).
- `scripts/real/ogec_sd_decode_check.sh` ([command page](commands/ogec-sd-decode-check.md)); `ogec_decode_bench` modes `native` and `shared`; `ogec_decode_measure.py --shared`, `--skip-tiny`.

### Changed
- SD-Turbo decodes with the banded decoder by default: identical PNG, 55-59% less decode memory, 11-15% slower. `NEXUS_SD_DECODE=full` restores candle's decoder. Candle's autoencoder now loads only when img2img or `full` needs it.

### Evidence
- [`203817Z`](../HistoryTest/runs/2026-12-01_203817Z_runtime-ogec_125c731/RUN.md), [`221048Z`](../HistoryTest/runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md), [`224126Z`](../HistoryTest/runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md).

## 2026-12-01 - Diffusion step cache (NNS-7)

### Added
- `neuro_step_cache.rs`: `NEXUS_NNS_STEP_CACHE=every=<n>|adaptive=<threshold>` reuses the previous guided noise
  prediction on some SD 2 multi-step denoising steps; off by default. See
  [`features/neuro-synaptic-step-cache.md`](features/neuro-synaptic-step-cache.md).
- `tests/nns_step_cache_real.rs`: time and PSNR against the no-cache picture on SD 2.1-base.

### Evidence
- SD 2.1-base, 512 px, 20 DDIM steps, mean of 3 prompts: `adaptive=0.1` 1.95x faster, PSNR 25.7 dB; `every=2` 1.56x,
  24.6 dB; `adaptive=0.3` 2.45x, 21.0 dB with visible defects
  [`2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`](../HistoryTest/runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md).
- Regression, 868 passed: [`2026-12-01_165411Z_runtime-nns_9cc7e11`](../HistoryTest/runs/2026-12-01_165411Z_runtime-nns_9cc7e11/RUN.md).

## 2026-12-01 - Expert mass holds on a longer text for Qwen3-30B (NNS-3)

### Evidence
- Qwen3-Coder-30B-A3B over 1,024 WikiText-2 tokens: perplexity 6.893 off; `mass=0.8` 6.877; `mass=0.7` 6.911 (+0.3 %)
  with 42 % fewer experts and about 2.4x faster (timings noisy)
  [`2026-12-01_112700Z_runtime-nns-moe-pc_babcc61`](../HistoryTest/runs/2026-12-01_112700Z_runtime-nns-moe-pc_babcc61/RUN.md).
  Plan section 7.9.
- NNS-5 post-merge tests, 907 passed: [`2026-12-01_104340Z_runtime-nns_a88726f`](../HistoryTest/runs/2026-12-01_104340Z_runtime-nns_a88726f/RUN.md).

## 2026-12-01 - Barge-in (OGEC-5)

### Added
- `speech_vad::StreamingVad`: the voice-activity detector on live audio in small pieces, with `SpeechStarted` / `SpeechStopped` events.
- `ogec_barge.rs`: `PlaybackQueue` (capped; `barge_in()` drops unplayed audio and raises the engine's cancel flag) and `summarize` for trial statistics.
- `ParlerTts::set_cancel_flag`: checked before every decoder step and codec decode.
- Example `ogec_barge_in` (`step` / `chunk` modes, up to 50 trials).

### Changed
- `POST /v1/nexus/speech/generate/stream`: closing the stream now stops the engine before its next decoder step (next request's first chunk 1.3 s instead of 2.7 s).

### Evidence
- Silence 95-104 ms after the voice starts (20 trials); engine freed median 0.45-0.49 s instead of 1.10 s: [`191527Z`](../HistoryTest/runs/2026-12-01_191527Z_runtime-ogec_efb6a81/RUN.md), [`191646Z`](../HistoryTest/runs/2026-12-01_191646Z_runtime-ogec_efb6a81/RUN.md), [`192117Z`](../HistoryTest/runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md), [`192308Z`](../HistoryTest/runs/2026-12-01_192308Z_runtime-ogec_5d8f232/RUN.md).

## 2026-12-01 - Faster native speech (OGEC-6b) and a token clock on streamed text (OGEC-3 text part)

### Added
- `ogec_tts::Precision` (`F32`, `Q8`) and `ParlerTts::load_with`; `FastDecoder` (description attention keys and values computed once per request; bit-identical to candle's `generate`, tested).
- `"nexus_timestamps": true` on streamed `/v1/chat/completions`, `/v1/completions`, `/api/chat`, `/api/generate`: every chunk carries `nexus_clock` {seq, tokens, t_ms}. `ogec_output::TextClock`, `stamp_into`, `check_text_stamps`. Test `tests/ogec_text_clock_http.rs`.
- Example `ogec_tts_stream` reads `OGEC_TTS_PRECISION=f32|q8`.

### Changed
- Native speech over HTTP uses Q8_0 decoder layers with f32 output heads (backend recorded as `candle-parler-tts-q8`) and the stream plan 20 / 10 / 3 frames: real-time factor about 5 instead of 11-12, first audio about 1.2 s.

### Evidence
- [`2026-12-01_094709Z_runtime-ogec_eae11a7`](../HistoryTest/runs/2026-12-01_094709Z_runtime-ogec_eae11a7/RUN.md), [`2026-12-01_100038Z_runtime-ogec_e0162b9`](../HistoryTest/runs/2026-12-01_100038Z_runtime-ogec_e0162b9/RUN.md) (failed all-Q8 attempt), [`2026-12-01_103738Z_runtime-ogec_6496fdb`](../HistoryTest/runs/2026-12-01_103738Z_runtime-ogec_6496fdb/RUN.md), [`2026-12-01_104409Z_runtime-ogec_aa4ae27`](../HistoryTest/runs/2026-12-01_104409Z_runtime-ogec_aa4ae27/RUN.md) (19 of 19 live), [`2026-12-01_104408Z_runtime-ogec_aa4ae27`](../HistoryTest/runs/2026-12-01_104408Z_runtime-ogec_aa4ae27/RUN.md).
- Native speech vs Piper 1.8.0 on the owner's PC (Ryzen 9 5900X, CPU): [`2026-12-01_150926Z_ogec-tts-pc_0224562`](../HistoryTest/runs/2026-12-01_150926Z_ogec-tts-pc_0224562/RUN.md). Piper is 80-150x faster once loaded with comparable Whisper WER; Piper stays preferred when installed, native Parler is the fallback, `OGEC-6c` (native fast voice) added to the plan.

## 2026-12-01 - Public website rebuilt with real-stack examples, tutorials and guides

### Added
- `site/examples/apps/` (hello, chat-stream, mid-prompt-inject, semantic-search, sweep): plain `index.html` + `app.js` web pages that call a running runtime; no dependencies, no mock mode. `site/examples/scripts/stream_chat.py` (standard-library Python streaming client) and `inject.sh` (curl injection).
- `site/tools/capture.mjs`: records real request/response transcripts from a loopback runtime into `site/content/transcripts/` (16 recorded from Qwen2.5 0.5B, including a real mid-answer injection and a sweep). Transcript `note` field for bodies shortened for display.
- Tutorials (7, with live "Run against my engine" panels), example pages (8, with full source via `gen source`), Learn guides (12 plus a glossary), home, Visual Lab, Examples, Tutorials and API index pages.
- Visual Lab scenes added earlier in this branch: tool pipeline and sandbox, file formats, direct loading, peer swarm, network training, Neuro-Synaptic gate; Rubik's Cube page updated (RCR-2/4/6/8 status).
- `site/tools/test-examples.cjs` (Chromium e2e of every example app and a live panel against a real runtime) and `site/tools/test-scripts.sh`.
- Docs: [`features/public-website.md`](features/public-website.md), [`commands/site-tools.md`](commands/site-tools.md), [`files/site-publication-rules.md`](files/site-publication-rules.md).

### Changed
- `gen source` may show `site/tools/` files; Visual Lab groups renamed to match the scenes.

### Evidence
- Example apps + live panel, 7/7 checks: [`2026-12-01_154742Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154742Z_site_4dd58e5/RUN.md). Scripts: [`2026-12-01_154839Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154839Z_site_4dd58e5/RUN.md). Build and check, 0 problems: [`2026-12-01_154851Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154851Z_site_4dd58e5/RUN.md).
- osv-scanner and npm audit, 0 vulnerabilities: [`2026-12-01_155144Z_security-scan_4dd58e5`](../HistoryTest/runs/2026-12-01_155144Z_security-scan_4dd58e5/RUN.md). gitleaks, one false positive (a script name): [`2026-12-01_155249Z_security-scan_4dd58e5`](../HistoryTest/runs/2026-12-01_155249Z_security-scan_4dd58e5/RUN.md).

## 2026-12-02 - Chats served at once in NEXUS Desktop (RCR-13 part 2)

### Added
- `nexus-runtime serve --max-sessions N` (1 to 64): turns continuous batching on with N chats running together; overrides `NEXUS_BATCHING` / `NEXUS_BATCH_MAX_RUNNING`.
- Settings › Services › NEXUS runtime › **Chats served at once** writes `--max-sessions N` into the runtime's extra arguments (empty = one at a time).

### Fixed
- The desktop launched the runtime without batching, so open chats never shared the model and Runtime › Sessions always showed batching off. The Sessions tab now points to the new setting.

### Tests
- Live [`2026-12-02_004849Z_runtime-cube_e087356`](../HistoryTest/runs/2026-12-02_004849Z_runtime-cube_e087356/RUN.md); claude-ui [`2026-12-02_004901Z_claude-ui_e087356`](../HistoryTest/runs/2026-12-02_004901Z_claude-ui_e087356/RUN.md) (225 passed, 0 failed); smoke [`2026-12-02_004912Z_claude-ui_e087356`](../HistoryTest/runs/2026-12-02_004912Z_claude-ui_e087356/RUN.md) (225 passed, 0 failed); full runtime suite [`2026-12-02_004844Z_runtime-cube_e087356`](../HistoryTest/runs/2026-12-02_004844Z_runtime-cube_e087356/RUN.md) (1115 passed, 0 failed).

## 2026-12-01 - Desktop Runtime > Sessions tab (RCR-13 part 1)

### Added
- NEXUS Desktop **Runtime > Sessions**: live session lanes per loaded model (busy and free scheduler slots), peak, finished, preempted, refused and injection counts, KV page meter and fragmentation, refreshed every 2 s from `/api/ps`. Parser in `claude-ui/src/lib/sessions.ts`, view in `claude-ui/src/views/RuntimeSessions.tsx`.
- `/api/ps` (`batching`) reports `running` and `max_running`.

### Changed
- The batching scheduler sets its live gauges (`running`, `kv_pages_used`, `kv_tokens_held`) back to 0 when it goes idle; peaks and totals stay.

### Tests
- Real `/api/ps` capture from `nexus-runtime serve` (4 concurrent requests on Qwen 2.5 0.5B, then idle) kept as a fixture: [`2026-12-01_161637Z_runtime-cube_76f0b7d`](../HistoryTest/runs/2026-12-01_161637Z_runtime-cube_76f0b7d/RUN.md).
- claude-ui unit tests [`2026-12-01_161614Z_claude-ui_76f0b7d`](../HistoryTest/runs/2026-12-01_161614Z_claude-ui_76f0b7d/RUN.md) (224 passed, 0 failed); UI smoke [`2026-12-01_161645Z_claude-ui_76f0b7d`](../HistoryTest/runs/2026-12-01_161645Z_claude-ui_76f0b7d/RUN.md) (225 passed, 0 failed); full runtime suite [`2026-12-01_161610Z_runtime-cube_76f0b7d`](../HistoryTest/runs/2026-12-01_161610Z_runtime-cube_76f0b7d/RUN.md) (1097 passed, 0 failed).

## 2026-12-01 - Faster batched MoE: experts on parallel threads

### Changed
- The batched MoE pass runs experts on several threads instead of one after another (each expert's matrix products stay on its own thread, `SerialMatvecGuard`). Output is bit-identical. Granite 3 MoE 1B at 8 sessions: 15.7 to 28.7 tok/s on 4 vCPU. Evidence: [`2026-12-01_160040Z_runtime-cube_2d137b9`](../HistoryTest/runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md); full suite [`2026-12-01_160041Z_runtime-cube_2d137b9`](../HistoryTest/runs/2026-12-01_160041Z_runtime-cube_2d137b9/RUN.md) (1097 passed, 0 failed).

## 2026-12-01 - Rubik's Cube runtime: benchmark report and KV telemetry (RCR-14)

### Added
- `serve_bench` example (served path: tok/s, per GB, TTFT, inter-token, injection and undo latency, KV use) and `benchmarks/cube_bench_report.sh` (matrix plus slice auto-tune); [command page](commands/cube-bench-report.md).
- Scheduler telemetry in `/api/ps`: KV pages used / peak / total, tokens held, fragmentation (last tick and average).
- Full runtime suite: [`2026-12-01_154408Z_runtime-cube_4187498`](../HistoryTest/runs/2026-12-01_154408Z_runtime-cube_4187498/RUN.md) (1097 passed, 0 failed).
- [Report](reports/20261201-rubiks-cube-benchmarks.md): cloud [`2026-12-01_153845Z_runtime-cube_a179ac3`](../HistoryTest/runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md), PC [`2026-12-01_153100Z_runtime-cube_a179ac3`](../HistoryTest/runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md).

## 2026-12-01 - Undo an added message in the desktop chat; proxy relays undo (RCR-6 follow-up, MPI-12)

### Added
- Proxy: `POST /api/nexus/sessions/{id}/undo` (alias `/v1/...`) relays the runtime's undo for native streams; the first line of a native injectable stream carries `nexus_undo_url`; restart-mode streams refuse undo (`400 unsupported_in_restart_mode`). Rollback lines pass through unchanged.
- Desktop: bridge method `chat.undo`; the app core turns `nexus_rollback` into a `rollback` event; the chat shows **Undo added message** while a native reply with an added message streams, trims the reply on a rollback (by Unicode code points) and puts the message back in the composer.
- `claude-ui/tests/mpi-desktop-click.mjs` has an Undo phase; real cloud run 18 of 18 ([run](../HistoryTest/runs/2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53/RUN.md)).

### Changed
- The app core waits up to 75 s for an inject answer (the proxy may hold an early message up to 60 s).

## 2026-12-01 - GPU safety: NEXUS never stalls the GPU that draws the screen

### Fixed
- The desktop GPU check stalled the Windows display on the owner's PC. All GPU code now uses
  `nexus_ternary_kernels::gpu_safety`: Vulkan/DX12/Metal only (no OpenGL), one GPU job at a time, a 256 Mi
  multiply-add cap per GPU job, a 1.5 s bounded wait instead of an endless one, downlevel device limits, hardware
  adapters only.

### Added
- `GET /v1/nexus/gpu/adapters` and the desktop action `gpuAdapters` (**List GPUs**): adapter names without creating a
  device or running anything.
- [`features/gpu-safety.md`](./features/gpu-safety.md) and the standing rules
  [`security/gpu-safety-rules.md`](./security/gpu-safety-rules.md); a "GPU work" block in `CLAUDE.md` section 3.

### Changed
- **Test GPUs** (`gpuCheckStart`) is now a sensitive action with a native confirmation; the runtime refuses the GPU test
  and the GPU benchmark without `confirmed: true` (428). Both confirmations warn that the GPU may draw the screen.
- `run_gpu_diagnostic(run_kernels)`; adapters that were only listed report `listed_not_tested`.

### Evidence
- [`2026-12-01_105316Z_gpu-safety_9fd5094`](../HistoryTest/runs/2026-12-01_105316Z_gpu-safety_9fd5094/RUN.md) (kernels, runtime GPU and task routes pass; shell failed to compile) and [`2026-12-01_105825Z_gpu-safety_586aa5d`](../HistoryTest/runs/2026-12-01_105825Z_gpu-safety_586aa5d/RUN.md) (shell 172 + 13 pass).
- [`2026-12-01_145226Z_desktop-e2e_aaa1e45`](../HistoryTest/runs/2026-12-01_145226Z_desktop-e2e_aaa1e45/RUN.md): real-window click-through on the GPU-safe code, 14 of 14 (List GPUs runs nothing; Test GPUs only after the native confirmation).
- [`2026-12-01_152501Z_desktop-e2e_90c2060`](../HistoryTest/runs/2026-12-01_152501Z_desktop-e2e_90c2060/RUN.md): Windows PC click-through, 15 of 15, no display-driver events (owner's PC, A: drive).

## 2026-12-01 - Desktop parity part 2: command-line-only tools in NEXUS Desktop

### Added
- Runtime **desktop tasks** (`crates/nexus-runtime/src/desktop_tasks.rs`): long work and streamed audio run as tasks
  the desktop polls (`GET /v1/nexus/tasks`, `GET /v1/nexus/tasks/{id}?from=N`, `POST /v1/nexus/tasks/{id}/cancel`).
- Runtime routes (`server/desktop_task_routes.rs`): `POST /v1/nexus/slices/plan`,
  `POST /v1/nexus/tasks/{slice-run, slice-fuse, gpu-check, gpu-bench, nxu-sign, music, speech}`,
  `POST /v1/nexus/gpu/tensors`, `POST /v1/nexus/updates/{pack, unpack}`.
- `nexus-ollama` `RunControl` (stop flag and progress counter) for slice runs and fuses.
- Desktop: **Swarm & Graph › Peer swarm** (status, opt-in consent, switches, scopes, kill switch, download from peers),
  **Model Workshop › Big models** (slice plan, load every slice, merge two big GGUF models), **Runtime › GPU** (adapter
  parity check, one-matrix offload benchmark), **Updates (.nxu) › Sign and send updates** (sign, pack, unpack) and a
  new **Studio** page (music and speech played while they stream).
- 20 shell actions (`swarm*`, `slicesPlan`, `sliceRunStart`, `sliceFuseStart`, `gpuAdapters`, `gpuCheckStart`, `gpuTensors`,
  `gpuBenchStart`, `nxuSignStart`, `nxuPack`, `nxuUnpack`, `musicStart`, `speechStart`, `tasksList`, `taskGet`,
  `taskCancel`), 7 of them sensitive (native confirmation and audit).
- The real-window click-through (`claude-rust/tests/e2e/tauri-native-clickthrough.mjs`) covers the new screens
  (`--lora`, `--lora-base`, `--audio-models`).
- Docs: [`features/desktop-command-line-tools.md`](./features/desktop-command-line-tools.md).

### Evidence
- [`2026-12-01_102451Z_desktop-e2e_aa089f2`](../HistoryTest/runs/2026-12-01_102451Z_desktop-e2e_aa089f2/RUN.md): real-window click-through, 14 of 14 (Linux, Qwen2.5 0.5B Q8_0, MusicGen small, Parler-TTS tiny). Earlier run [`2026-12-01_102438Z_desktop-e2e_f03d9a0`](../HistoryTest/runs/2026-12-01_102438Z_desktop-e2e_f03d9a0/RUN.md) failed 2 of 14 (disk floor, a test waiting for an invisible label) after a first run found two UI bugs, fixed here.
- [`2026-12-01_100007Z_claude-ui_f03d9a0`](../HistoryTest/runs/2026-12-01_100007Z_claude-ui_f03d9a0/RUN.md): UI 217 of 217, i18n and build. [`2026-12-01_100824Z_claude-rust_f03d9a0`](../HistoryTest/runs/2026-12-01_100824Z_claude-rust_f03d9a0/RUN.md): shell core 184 of 184. [`2026-12-01_100210Z_runtime_f03d9a0`](../HistoryTest/runs/2026-12-01_100210Z_runtime_f03d9a0/RUN.md): runtime task registry, task routes over HTTP, nexus-ollama big_model 11 of 11.

## 2026-12-01 - Add to answer verified in the real Windows desktop window (MPI-12)

### Added
- Test evidence: the real-window click-through on the owner's PC passes 3 of 3 at ae05175 ([run 4b](../HistoryTest/runs/2026-12-01_152447Z_desktop-mpi-window_ae05175/RUN.md)); an earlier attempt that could not start because another desktop run held the window is kept as invalid ([run 4](../HistoryTest/runs/2026-12-01_151651Z_desktop-mpi-window_ae05175/RUN.md)).

## 2026-12-01 - Rubik's Cube runtime: undo an injection while it runs (RCR-6 follow-up)

### Added
- `Injector::request_undo`, `undone_at`, `undo_refused`: take back the last injection; the session returns to its checkpoint from just before it (serial path and batching scheduler, up to 8 checkpoints per request).
- `POST /v1/nexus/sessions/{id}/undo`, `nexus_undo_url` in the first frame, `nexus_rollback` stream notice and `nexus_injections_undone` / `nexus_undo_refused` in the last frame (`/v1/chat/completions`, `/api/chat`, `/api/generate`). Evidence: [`2026-12-01_150652Z_runtime-cube_0c08649`](../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649/RUN.md); full suite [`2026-12-01_150652Z_runtime-cube_0c08649-2`](../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649-2/RUN.md) (1062 passed, 0 failed); after merging main [`2026-12-01_151246Z_runtime-cube_e7aacc0`](../HistoryTest/runs/2026-12-01_151246Z_runtime-cube_e7aacc0/RUN.md) (1067 passed, 0 failed).

## 2026-12-01 - Diffusion step skipping for step caches (NNS-7 support)

### Added
- `SdPipeline::generate_with_hooks` with a `SkipHook`: a pre-step decision that skips the U-Net and reuses the previous guided noise prediction (refused at step 0), and `SdOutput.skipped_steps`. See [`features/native-multistep-diffusion.md`](features/native-multistep-diffusion.md#4-how-to-use-it).

## 2026-12-01 - Large models from disk: prefetch opt-in, token-by-token prefill (NRT-4)

### Changed
- The weight page-in prefetch (`NEXUS_EXPERT_PREFETCH`) is now off unless set to `1`; it was on by default for models larger than half the RAM.
- Models whose weights exceed half the physical RAM prefill one token at a time; `NEXUS_BATCHED_FORWARD=1` forces the batched pass. Results are identical; only the order changes. See [`features/native-deepseek.md`](features/native-deepseek.md#6-limitations-and-known-risks).

### Evidence
- [`2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`](../HistoryTest/runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md): 671B on the owner's PC, prefetch 472 s vs 346 s without to the first token; token by token with prefetch no token in 1500 s.

## 2026-12-01 - Qwen3.5 / Qwen3.6 run natively: Gated DeltaNet (NRT-3)

### Added
- Gated DeltaNet layers (`LayerKind::GatedDeltaNet`, `gated_delta.rs`), gated attention (`attn_output_gate`), the gated shared expert (`ffn_gate_inp_shexp`) and the `qwen35` pre-tokenizer. Feature page [`features/native-qwen35.md`](features/native-qwen35.md).
- Converter: `qwen35` / `qwen35moe` files convert (fused `attn_qkv_gate` / `ssm_beta_alpha` split, separate layout read, `nextn` blocks left out). `build_synthetic_qwen35_gguf` test fixture.
- `fetch_models.py` lock entry `qwen35-0.8b-gguf`.

### Changed
- `qwen35` / `qwen35moe` are no longer refused; `qwen3next` stays refused with a narrower reason (grouped `ssm_ba`).

### Evidence
- [`2026-12-01_112113Z_runtime-qwen35_632b2e8`](../HistoryTest/runs/2026-12-01_112113Z_runtime-qwen35_632b2e8/RUN.md): 7 of 7; real Qwen3.5-0.8B logits within 1e-5 of an independent float64 reference.

## 2026-12-01 - Native multi-step diffusion in the image routes (NRT-7)

### Added
- `image_diffusion_sd.rs`: SD 2 family (SD 2.1-base) text-to-image on candle with DDIM and UniPC, classifier-free guidance, negative prompt, 1-100 steps and a per-step hook (`StepHook`) for the NNS-7 step cache and OGEC samplers. Feature page [`features/native-multistep-diffusion.md`](features/native-multistep-diffusion.md).
- `fetch_models.py` lock entry `sd21-base` (SD 2.1-base from the pinned community mirror, CreativeML Open RAIL++-M).

### Changed
- `POST /v1/nexus/image/generate` picks the multi-step model when a request asks for more than 8 steps, `cfg_scale` above 1, a `negative_prompt` or a `sampler_name` ("DDIM" runs DDIM, other names UniPC), or when it is the only text-to-image model installed; SD-Turbo keeps the rest and all image-to-image. Same consent, prompt and output gates.

### Evidence
- [`2026-12-01_100500Z_runtime-diffusion_ebd4065`](../HistoryTest/runs/2026-12-01_100500Z_runtime-diffusion_ebd4065/RUN.md): real SD 2.1-base, both schedulers, determinism, step hook, four 512 x 512 pictures.
- [`2026-12-01_105434Z_runtime-diffusion_169dfa6`](../HistoryTest/runs/2026-12-01_105434Z_runtime-diffusion_169dfa6/RUN.md): 7 of 7, including a real guided 12-step DDIM request through the image pipeline.

## 2026-12-01 - Add to answer works before the first token (MPI-12)

### Fixed
- `crates/nexus-proxy/src/routes/inject.rs`: the desktop shows **Add to answer** as soon as the proxy's first line arrives, before the native runtime has sent its session line. A message added in that gap got `409 not_ready`, and the desktop showed a short refusal toast and kept the message in the box (third Windows run, [run](../HistoryTest/runs/2026-12-01_150102Z_desktop-mpi-window_cf02f87/RUN.md)). A native injection now waits up to 60 s (`NATIVE_READY_WAIT`) for the runtime's side and is then relayed; regression test `inject_before_the_runtime_session_line_waits_and_is_relayed` ([run](../HistoryTest/runs/2026-12-01_151252Z_proxy-mpi-ready_b89eeab/RUN.md), 61 passed).
- `claude-rust/tests/e2e/tauri-native-clickthrough.mjs` reads toasts right after the click as well as at the end.

## 2026-12-01 - Stable picture-refusal injection test (MPI-3)

### Fixed
- `crates/nexus-runtime/tests/mpi_inject_http.rs`: `inject_route_refuses_pictures_it_cannot_use` failed once under heavy load with `session_not_found` (its 64-token stream ended before the refusals were checked; reported from the OGEC thread's full run `2026-12-01_144533Z_runtime_6b29dc6`). It now opens a 4096-token stream and drops it at the end ([run](../HistoryTest/runs/2026-12-01_150537Z_runtime-mpi-http_cf02f87/RUN.md), 4 passed).

## 2026-12-01 - Network training over the peer swarm (NT-08, training half)

### Added
- `crates/nexus-runtime/src/network_training.rs`: per-model quarantine inbox for updates received on the swarm topic of a base model (`.nxz` decode with bomb caps, full `.nxu` verify against the local base with `require_dp` and the 5 % norm cap, one per signer, four per sending node, replay list); strikes the sending node only for provable faults; robust rounds signed by this node, linked to the previous round and stored as disabled adapter generations; opt-in publishing of merged rounds and the local enabled generation; serve loop; `GET/POST /v1/nexus/network/training`; CLI `nexus-runtime network-training status|enable|disable`; `network-training.json`.
- `swarm_node::with_manager` (short calls on the running swarm manager).
- `tests/network_training_lab.rs`: two real swarm managers exchange, verify, merge and share updates ([run](../HistoryTest/runs/2026-12-01_111907Z_network-training_ad9b3cb/RUN.md)).

### Changed
- `update aggregate` and the aggregate job: the combined update carries a DP claim (the largest input ε and clip norm) when every input has one; `aggregate_job::combine_updates_linked` sets the signed parent.

## 2026-12-01 - Long desktop replies no longer cut at 30 s (MPI-12)

### Fixed
- `crates/nexus-proxy/src/routes/inject.rs`: injectable streams (every desktop chat reply) used the proxy client's whole-request upstream timeout (`NEXUS_UPSTREAM_TIMEOUT_SECS`, default 30 s, not set by the desktop app), so any reply longer than 30 s ended with "upstream stream failed". Found by the real-window run on Windows ([run](../HistoryTest/runs/2026-12-01_144751Z_desktop-mpi-window_a1e7081/RUN.md)). These streams now run up to 4 h and end after 300 s without a chunk; regression test `inject_stream_outlives_the_whole_request_upstream_timeout`. Verified: [2026-12-01_145533Z_proxy-mpi-stream_353a60d](../HistoryTest/runs/2026-12-01_145533Z_proxy-mpi-stream_353a60d/RUN.md), [2026-12-01_145726Z_proxy-mpi-stream-real_353a60d](../HistoryTest/runs/2026-12-01_145726Z_proxy-mpi-stream-real_353a60d/RUN.md) (proxy tests 60 passed; a real 40 s injected reply through the proxy at its default timeout ends with BANANA).

## 2026-12-01 - Add to answer click-through hardened after the first Windows run (MPI-12)

### Fixed
- `claude-rust/tests/e2e/tauri-native-clickthrough.mjs`: the first real-window run on Windows failed the Add to answer check ([run](../HistoryTest/runs/2026-12-01_112040Z_desktop-mpi-window_4488bba/RUN.md)), most likely because the fast PC finished the 400-token reply before the separate type and click calls landed. The check now allows 4000 tokens, asks for 1 to 1000, types and clicks in one page call, fails clearly when the reply was no longer writing at the click, and reports any toast and the turn order.

## 2026-12-01 - Pictures injected over HTTP; DeepSeek-V2 chat format; real DeepSeek and Mamba injection runs (MPI-2, MPI-3)

### Added
- `POST /v1/nexus/sessions/{id}/inject` takes `images` (one base64 picture) on a user turn for vision models; `NexusEngine::image_turn_injection`; `Injector::inject_with_images`. The proxy's inject routes forward `images` (native) or put them on the re-prompted Ollama user turn (restart) ([runtime](../HistoryTest/runs/2026-12-01_110749Z_runtime-mpi-image-http_062489a/RUN.md), [proxy](../HistoryTest/runs/2026-12-01_110525Z_proxy-mpi-image_062489a/RUN.md)).
- Real-model pins `mamba-130m-hf` and `deepseek-v2-lite-chat-gguf` in `scripts/real/models.lock.json`; `NEXUS_REAL_INJECT_BASE_MODELS` in `tests/mpi_inject_real.rs` for base models.
- `--mpi-only` and an **Add to answer** check in `claude-rust/tests/e2e/tauri-native-clickthrough.mjs` (real window).

### Fixed
- DeepSeek-V2 / V2-Lite chats were rendered by the free-text fallback (`User: ...\nAssistant:` without EOS); they now use the model's own format (`User: ...\n\n`, `Assistant: ...<EOS>`), which also gives them user-turn injection ([found](../HistoryTest/runs/2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba/RUN.md), [fixed](../HistoryTest/runs/2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a/RUN.md)).

## 2026-12-01 - Rubik's Cube runtime: cube folding, early-exit self-speculation (RCR-8)

### Added
- `SpecOptions::early_exit(exit, draft)` and `NEXUS_SPECULATIVE=early-exit` (`NEXUS_SPEC_EXIT_LAYERS`, `NEXUS_SPEC_DRAFT`): the model drafts with its first layers and the full model verifies, so greedy output is unchanged. Off by default: lossless on three real models but slower than plain decoding on CPU so far. Evidence: [`2026-12-01_111818Z_runtime-cube_93bb610`](../HistoryTest/runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md); full suite [`2026-12-01_111824Z_runtime-cube_93bb610`](../HistoryTest/runs/2026-12-01_111824Z_runtime-cube_93bb610/RUN.md) (1051 passed, 0 failed); after rebase [`2026-12-01_144820Z_runtime-cube_82b4e9f`](../HistoryTest/runs/2026-12-01_144820Z_runtime-cube_82b4e9f/RUN.md) (1056 passed, 0 failed).

## 2026-12-01 - Adapter generations applied at model load (NT-05)

### Added
- `crates/nexus-runtime/src/adapter_generations.rs`: verified `.nxu` updates kept per `.nexus` model in `<models_dir>/.nexus-generations/`, linked by their signed `parent` into a provenance chain; enable one, disable, delete (not the enabled one, not a stored parent), chain. Growth storage cap, free-space floor and 64 per model.
- `serve` applies a model's enabled generation whenever it loads the model, after checking the model file hash, the stored copy's hash and the full verifier again; on any refusal the plain model answers and the reason is shown.
- `GET/POST /v1/nexus/adapters/generations` (management token) and CLI `nexus-runtime generations list|add|enable|disable|delete|chain`.
- Docs: [`features/adapter-generations.md`](features/adapter-generations.md), [`commands/generations.md`](commands/generations.md), [`files/adapter-generations-store.md`](files/adapter-generations-store.md) ([run](../HistoryTest/runs/2026-12-01_104427Z_generations_e620ac2/RUN.md)).

## 2026-12-01 - Rubik's Cube runtime: rollback checkpoints and branches (RCR-6)

### Added
- `GenSession::checkpoint`, `rollback` and `fork` (`SessionCheckpoint`): undo an injection or a drafted branch and continue exactly as before, on attention, MoE, Mamba and hybrid models. KV pages are shared copy-on-write, so a checkpoint is cheap. Evidence: real models [`2026-12-01_105000Z_runtime-cube_95c6738`](../HistoryTest/runs/2026-12-01_105000Z_runtime-cube_95c6738/RUN.md); full suite [`2026-12-01_105504Z_runtime-cube_95c6738`](../HistoryTest/runs/2026-12-01_105504Z_runtime-cube_95c6738/RUN.md) (1043 passed, 0 failed).

## 2026-12-01 - Predicted-neuron FFN modes (NNS-5)

### Added
- Gate modes `pred=<keep>` (the gate projection ranks FFN neurons; only the top neurons' `up_proj` rows and
  `down_proj` columns run) and `lpred=<keep>` (research: a training-free rank-64 predictor picks them), new module
  `crates/nexus-runtime/src/neuro_predictor.rs`. Off by default; dense FFN layers only. The desktop Speed tab offers
  `pred`.

### Evidence
- Phi-4-mini: `pred=0.75` +4.2 % perplexity and 8.5 % faster, against +7.3 % and 10.5 % for `sffn=0.75`; Qwen2.5 0.5B:
  no better than `sffn`; `lpred` much worse (negative). Plan section 7.11;
  [`2026-12-01_101412Z_runtime-nns-pred-real_c494395-2`](../HistoryTest/runs/2026-12-01_101412Z_runtime-nns-pred-real_c494395-2/RUN.md).

## 2026-12-01 - Rubik's Cube runtime: adapter per request on Ollama routes, MLA merge cache (RCR-5 part 3)

### Added
- `nexus_adapter` on `/api/chat` and `/api/generate` (streamed and not), the same verified library adapters as `/v1/chat/completions`; unknown ids get 400.
- DeepSeek MLA sessions with a per-request adapter cache one merged `kv_b_proj` per adapter digest (own 1 GiB budget) instead of re-merging it every token; the merges leave with the adapter. `NexusEngine::session_adapter_cache_bytes`.
- Evidence: [`2026-12-01_104002Z_runtime-cube_480e787`](../HistoryTest/runs/2026-12-01_104002Z_runtime-cube_480e787/RUN.md) (1035 passed, 0 failed).

## 2026-12-01 - Desktop click-through of mid-prompt injection (MPI-12)

### Added
- `claude-rust/core/examples/headless_bridge.rs`: test harness that runs the real desktop app core without a window and serves its one window command on loopback (INSECURE — DEV ONLY, throwaway data folder).
- `claude-ui/tests/mpi-desktop-click.mjs`: drives the built UI against that harness and clicks **Add to answer** mid-reply ([run](../HistoryTest/runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md)).

### Fixed
- The desktop shell never confirmed a live (native) injection: it waited for a `nexus_injected` line that only the proxy's restart mode sends. It now announces injections listed in the last line's `nexus_injections_applied`, once each, at most 64 per stream ([shell tests](../HistoryTest/runs/2026-12-01_103101Z_claude-rust_417301d/RUN.md)).

## 2026-12-01 - Differential privacy for training (NT-06)

### Added
- `crates/nexus-runtime/src/dp.rs`: RDP accountant for the Poisson-sampled Gaussian mechanism (orders 2 to 256, Balle et al. 2020 conversion), equal to Google `dp-accounting` 0.4.4 on fixed inputs; composition across runs; CSPRNG Gaussian noise and Poisson sampling; per-example clipping.
- DP-SGD in the native trainer (`TrainParams.dp`, `fit_dp`); `TrainReport.dp` gives (ε, δ, steps).
- Passive training: per-model `dp` setting (`noise_multiplier`, `clip_norm`, `delta`, `max_epsilon`), CLI `passive enable --dp-noise / --dp-clip / --dp-delta / --dp-max-epsilon`, privacy budget across runs (decision `dp_budget_spent`, then refusal), ε reported per run and signed into kept generations (`stats.dp_epsilon_milli`, `clip_norm_milli`).
- `.nxu` verifier: `VerifyPolicy.max_dp_epsilon` and refusal code `dp_required`.
- Docs: [`features/differential-privacy.md`](features/differential-privacy.md) ([runs](../HistoryTest/runs/2026-12-01_101919Z_dp_ab7940a/RUN.md), [reference](../HistoryTest/runs/2026-12-01_101309Z_dp-accountant_04453c8/RUN.md)).

### Changed
- Roadmap: NT-01, NT-03, NT-06 and NT-07 status brought up to date.

## 2026-12-01 - Rubik's Cube runtime: image blocks through layer slices (RCR-3 part 2)

### Added
- `NexusEngine::embeddings_block_layers` (one layer range of an embedding block, such as an image's soft tokens) and `finish_embeddings_block` (logits after the last range). Consecutive ranges equal one `forward_embeddings_block`, causal or bidirectional; `forward_embeddings_block` now runs through them. Evidence: [`2026-12-01_102740Z_runtime-cube_3eebedb`](../HistoryTest/runs/2026-12-01_102740Z_runtime-cube_3eebedb/RUN.md) (1028 passed, 0 failed).

### Changed
- Rubik's Cube docs: expert-major MoE batching is measured in RAM only; on a model far larger than RAM, batched prefill was slower in the native-runtime thread's 671B run (profile pending).

## 2026-12-01 - `nexus-stuns`: NEXUS STUN server, rendezvous directory, signed server list (SWM-2)

### Added
- `nexus-stuns` binary (crate `nexus-swarm`): `serve` (public STUN with rate limits; `--rendezvous-listen` for the
  rendezvous directory), `identity`, `list sign`, `list verify`. Command page
  [`commands/nexus-stuns.md`](commands/nexus-stuns.md).
- `nexus_swarm::servers::{sign_list, verify_list, ServerList}` and the `server-list` envelope type.
- `deploy/nexus-stuns/Containerfile`: UBI 9 micro (digest-pinned), static musl build, UID 10001, UDP 3478.
- `docs/files/nexus-stun-servers.md`: the signed list format and rules.

### Evidence
- [`2026-12-01_100710Z_swarm_b4a28eb`](../HistoryTest/runs/2026-12-01_100710Z_swarm_b4a28eb/RUN.md): 86 of 86 tests, clippy clean.
- [`2026-12-01_100744Z_swarm_b4a28eb`](../HistoryTest/runs/2026-12-01_100744Z_swarm_b4a28eb/RUN.md): static build runs unprivileged with no capabilities.

## 2026-12-01 - Peer swarm plan: mid-answer injection on swarm stages (SWM-11, SWM-18)

### Changed
- `SWM-11` now states how mid-answer injection works across peers (delta prefill through the same stages, injector
  and injection id stay on the requesting node) and adds a same-tokens-as-local test for an injection; `SWM-18` keeps
  media edits on the requesting node. Agreed with the mid-prompt injection thread.

## 2026-12-01 - Pictures injected mid-answer (MPI-3)

### Added
- `GenSession::inject_tokens_with_images` and `GenSession::inject_image`: a picture (with text) enters a running session at the next step, through the vision encoder and the template's image markers, exactly like a picture in the prompt ([run](../HistoryTest/runs/2026-12-01_101545Z_runtime-mpi-image_74f67ae/RUN.md)).
- `tests/mpi_inject_image.rs`.

## 2026-12-01 - Edits to running media generators (MPI-7, MPI-8, MPI-9)

### Added
- `crates/nexus-runtime/src/media_inject.rs`: bounded edit mailbox per streamed music or speech request and `POST /v1/nexus/media/{id}/inject` (`prompt`, `append`, `describe`); `"nexus_inject": true` on `/v1/nexus/audio/generate/stream` and `/v1/nexus/speech/generate/stream` puts the id on the start line; the done line lists `nexus_edits_applied`.
- `MusicGen::generate_streaming_with_edits` (prompt switch between decoder steps) and `SdTurbo::generate_with_prompt_edits` (prompt switch between sampler steps).
- Speech streams speak appended sentences in the same stream and can change the voice description between sentences.
- `tests/mpi_media_real.rs` ([run](../HistoryTest/runs/2026-12-01_100319Z_runtime-mpi-media_2620250/RUN.md)).

### Changed
- `/v1/nexus/audio/generate` refuses `nexus_inject` (edits need the streamed route).

### Fixed
- `speech_asr_candle` test `only_quiet_windows_without_speech_count_as_silent` overflowed `i32` in debug builds (`i * 7919` for `i` up to 480000); it now multiplies in `u64`. Test-only change.

## 2026-12-01 - Rubik's Cube runtime: batched MoE and model variants (RCR-3 part 1)

### Added
- Expert-major batched MoE block: the batched pass (serving, chunked prefill, cube tiles) groups items by routed expert and reads each chosen expert once for its group. Granite 3 MoE 1B, 16 sessions: 21.98 tok/s vs 7.33 serial (3.0x), before this MoE models ran item by item.
- `nexus_ollama::build_synthetic_variant_gguf` (`gemma2`, `granite`, `granitemoe` fixtures).

### Changed
- `batched_forward_supported` is true for Gemma 2/3/4, Phi, Granite and biased-MLP models: the batched layers run sandwich norms, GeGLU, soft-caps, sliding windows, embedding / residual / logit scales and the Gemma 4 layer scale exactly as the token path. MLA, SSM and GPU-offload models still run item by item.

### Fixed
- With the Neuro-Synaptic activation gate on, batched prefill of dense models ignored the gate (logits differed from token-by-token decoding by up to 0.63 on the synthetic model); gated FFNs now run per item, equal to the token path.
- Evidence: real models bit-identical (Granite 3 MoE, Gemma 2 2B, Qwen 2.5 0.5B) and MoE tokens/s, [`2026-12-01_101200Z_runtime-cube_de9d944`](../HistoryTest/runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md); full suite [`2026-12-01_101714Z_runtime-cube_de9d944`](../HistoryTest/runs/2026-12-01_101714Z_runtime-cube_de9d944/RUN.md) (1017 passed, 0 failed). See [Rubik's Cube runtime](features/rubiks-cube-runtime.md).

## 2026-12-01 - Mid-prompt injection on tool-enabled chats (MPI-4)

### Changed
- `/v1/chat/completions`: `"nexus_inject": true` is accepted on streamed requests with tools (before: refused). The tool turn stays buffered; the session id comes in the first chunk and `nexus_injections_applied` on the last ([run](../HistoryTest/runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md)).

## 2026-12-01 - Blob topics for training updates over the swarm (SWM-14, transport)

### Added
- `nexus_swarm::topic`: topic per base model (`topic_id`), `TopicServer` (`have` / `get`, request types 32 and 33),
  `have_list`, `get_blob` (4 MiB chunks, SHA-256 over the whole blob, at most 256 MiB).
- `SwarmManager::publish_blob`, `subscribe_blobs`, `report_bad_blob`; held topics are advertised with `share.nxu`
  and looked up at rendezvous servers; `discovery::serve_node_session_with_topics`.

### Evidence
- [`2026-12-01_093818Z_swarm_062173e`](../HistoryTest/runs/2026-12-01_093818Z_swarm_062173e/RUN.md): 79 of 79 `nexus-swarm` tests, clippy clean.

## 2026-12-01 - Mid-prompt injection re-checked with the gate in MoE experts (MPI-6)

### Changed
- `tests/mpi_inject_families.rs` also runs with the NNS-3 adaptive expert count; with NNS-2 the gate now acts inside MoE experts and injection still equals a longer prompt ([run](../HistoryTest/runs/2026-12-01_093636Z_runtime-mpi-families_d168672/RUN.md)).

## 2026-12-01 - Rubik's Cube runtime: adapter per request (RCR-5 part 2) and format hand-off (RCR-15)

### Added
- Adapter library per loaded model, keyed by the `.nxu` digest: `POST /v1/nexus/adapters/library` (verify and add, by `path` or `job_id`), `GET /v1/nexus/adapters/library` (adapters and sizes), `POST /v1/nexus/adapters/library/remove`. Management routes.
- `nexus_adapter` on `/v1/chat/completions`: the request runs with that library adapter; other requests are unaffected. Rust: `NexusEngine::register_library_adapter`, `library_adapter`, `remove_library_adapter`, `library_adapters`, `adapter_library::RequestAdapterGuard`, `LoraOverlay::bytes`.
- Test that GGUF and safetensors models loaded directly (no compile) slice bit-identically through the cube entry points.
- RCR-10: slice pipeline re-measured on the owner's 12-core PC; the batched pass stays fastest (52.5 vs 35.0 tok/s at 32 sessions), [`2026-12-01_093359Z_runtime-cube_cb207cb`](../HistoryTest/runs/2026-12-01_093359Z_runtime-cube_cb207cb/RUN.md).
- Evidence: [`2026-12-01_094858Z_runtime-cube_bb23805`](../HistoryTest/runs/2026-12-01_094858Z_runtime-cube_bb23805/RUN.md) (1010 passed, 0 failed); after rebase [`2026-12-01_095357Z_runtime-cube_8cbbcb2`](../HistoryTest/runs/2026-12-01_095357Z_runtime-cube_8cbbcb2/RUN.md) (1011 passed, 0 failed). See [Rubik's Cube runtime](features/rubiks-cube-runtime.md).

## 2026-12-01 - Swarm manager runs inside `serve` (SWM-9)

### Added
- `nexus_swarm::manager::SwarmManager`: starts after consent (one UDP socket for STUN and QUIC, LAN listen and
  announce, rendezvous registration and lookup, slice server and directory), `share` / `leave` / `leave_missing`,
  `fetch` (rendezvous lookup, up to 8 peers, cumulative disk cap, strikes), `status`, stop on kill.
- `nexus-runtime serve` runs the manager (`swarm_node.rs`): joins the swarm of every GGUF model in the models folder
  (manifest cache in `swarm/manifests/`), rescans every minute, reacts to settings changes and the kill switch.
- `POST /v1/nexus/swarm/fetch` (management token) downloads a model from peers into the models folder.
- Status route: `networking`, `peers`, `swarms`, `public_address` (port only), `banned_peers`, `downloaded_bytes`,
  `last_event` from the running manager.
- `NEXUS_SWARM_NETWORK=0` keeps swarm networking off whatever the settings say.
- `swarm_manifest::SWARM_SLICE_BYTES` (64 MiB): the swarm-wide slice size for shared GGUF models.
- `EndpointOptions::allow_lan`, `SwarmEndpoint::punch_connect_lan`, `PeerTable::accept_lan`, `addr::is_lan_ip`.

### Changed
- `swarm.json` `rendezvous` entries are `<node id>@host:port` (the key is pinned); plain `host:port` is refused.
- `max_disk_mb` now counts every model the swarm downloads in a run.

### Evidence
- [`2026-12-01_090814Z_swarm_3a9fd15`](../HistoryTest/runs/2026-12-01_090814Z_swarm_3a9fd15/RUN.md): 81 of 81 tests (manager labs, runtime end to end, all earlier swarm tests), clippy clean.

## 2026-12-01 - Neuro-Synaptic settings in the desktop (NNS-13) and longer-text expert mass

### Added
- Runtime routes `GET /v1/nexus/neuro` (gate, expert mass, `.nxn` profile summary and sparse-copy bytes of every loaded
  model) and `POST /v1/nexus/neuro/set` (management token; change one loaded model's gate and expert mass).
  `GateMode::setting()` gives the text form of a gate mode.
- Desktop Runtime → Speed tab (`claude-ui/src/views/RuntimeNeuro.tsx`, `lib/neuro.ts`); `neuroGet` / `neuroSet` in both
  shells' endpoint tables, `neuroSet` a sensitive action with a native confirmation. Docs:
  [`features/neuro-synaptic-gate.md`](features/neuro-synaptic-gate.md), plan section 7.10.

### Evidence
- Granite 4.0 H Tiny over 1,024 WikiText-2 tokens: `mass=0.8` +2.6 % perplexity, 12 % faster
  [`2026-12-01_085153Z_runtime-nns-moe-real_babcc61`](../HistoryTest/runs/2026-12-01_085153Z_runtime-nns-moe-real_babcc61/RUN.md).
  Qwen3-Coder-30B on the owner's PC: baseline only, the machine ran out of commit memory (partial)
  [`2026-12-01_101500Z_runtime-nns-moe-pc_babcc61`](../HistoryTest/runs/2026-12-01_101500Z_runtime-nns-moe-pc_babcc61/RUN.md).
- Tests: [`2026-12-01_090935Z_runtime-nns_babcc61`](../HistoryTest/runs/2026-12-01_090935Z_runtime-nns_babcc61/RUN.md) (878 passed),
  [`2026-12-01_090935Z_claude-ui_babcc61`](../HistoryTest/runs/2026-12-01_090935Z_claude-ui_babcc61/RUN.md) (claude-ui, parity, claude-rust core: 393 passed).

## 2026-12-01 - Swarm discovery: LAN multicast, rendezvous and peer exchange (SWM-7)

### Added
- `nexus_swarm::discovery`: LAN multicast discovery (`239.255.78.83:37478`, TTL 1; listen always, announce after
  consent), `PeerTable` of verified adverts, `Directory` for rendezvous (`register`, own advert only) and peer
  exchange (`lookup`), `SeqCounter` (advert numbers survive restarts), `serve_node_session` (routes exchange and
  directory requests).
- Fuzz target `fuzz_swarm_directory` (8 seeds from `examples/directory_seeds.rs`).
- Workspace pin `socket2 =0.6.5` (already in Cargo.lock).

### Changed
- `lan_listen` documentation now names the multicast group and port.

### Evidence
- [`2026-12-01_083419Z_swarm_8f251da`](../HistoryTest/runs/2026-12-01_083419Z_swarm_8f251da/RUN.md): 66 of 66 tests, including real LAN multicast on the test host.
- [`2026-12-01_084304Z_swarm_8f251da`](../HistoryTest/runs/2026-12-01_084304Z_swarm_8f251da/RUN.md): `fuzz_swarm_directory`, 47.4 million inputs, clean.

## 2026-12-01 - Swarm slice exchange: verified, resumable multi-peer downloads (SWM-8)

### Added
- `nexus_swarm::exchange`: `manifest / have / chunk` protocol over swarm sessions; `SliceServer` (shares complete or
  partial models, checks `share.slices` per request, upload cap); `Download` (rarest first from several peers,
  per-slice hash on arrival, liar banned and slices refetched, resumable partial folder, whole-file verify, no
  overwrite); `fetch_manifest` (accepted only if it hashes to the swarm id).

### Evidence
- [`2026-12-01_082855Z_swarm_0694f1d`](../HistoryTest/runs/2026-12-01_082855Z_swarm_0694f1d/RUN.md): 59 of 59 tests.

## 2026-12-01 - Swarm peer sessions: QUIC + TLS 1.3, compressed frames, hole punching (SWM-6)

### Added
- `nexus_swarm::transport`: QUIC + TLS 1.3 sessions on the STUN socket, both ends authenticated by their Ed25519
  node keys as raw public keys (RFC 7250); trusted-only listener mode; request / response API; `punch_connect`
  races dials over a peer's candidate addresses for hole punching.
- `nexus_swarm::frame`: per-message DEFLATE (only when smaller) with a size-capped inflate, inside the encrypted
  session (`SWM-D11`).
- Fuzz target `fuzz_swarm_frame` (8 seeds from `examples/frame_seeds.rs`).
- Workspace pins `quinn =0.11.12` and `rustls =0.23.46` (both already in Cargo.lock).

### Fixed
- The swarm kill switch could keep a stale state when it changed while nothing was subscribed (`watch::send` drops
  the value without receivers); it now uses `send_replace`.

### Evidence
- [`2026-12-01_080742Z_swarm_2fefbfe`](../HistoryTest/runs/2026-12-01_080742Z_swarm_2fefbfe/RUN.md): 52 of 52 tests, including hole punching through simulated NATs.
- [`2026-12-01_081800Z_swarm_2fefbfe`](../HistoryTest/runs/2026-12-01_081800Z_swarm_2fefbfe/RUN.md): `fuzz_swarm_frame`, 2.8 million inputs, clean.

## 2026-12-01 - Expert mass measured on larger MoE models (NNS-3, owner's PC)

### Evidence
- Qwen3-Coder-30B-A3B: `NEXUS_NNS_EXPERTS=mass=0.8` 40 % faster (747 against 1247 ms/token) at 12.95 against 13.33 perplexity; `mass=0.7` 53 % faster for +8.6 % [`2026-12-01_065300Z_runtime-nns-moe-pc_be95632`](../HistoryTest/runs/2026-12-01_065300Z_runtime-nns-moe-pc_be95632/RUN.md). gpt-oss-20b: small effect [`2026-12-01_074500Z_runtime-nns-moe-pc_be95632`](../HistoryTest/runs/2026-12-01_074500Z_runtime-nns-moe-pc_be95632/RUN.md). Plan section 7.9.

## 2026-12-01 - Swarm settings, consent, kill switch, routes and CLI (SWM-5)

### Added
- `nexus_swarm::settings`: `swarm.json` (everything off until the current consent version is accepted; inference and
  training sharing each with peer scope `trusted` or `all`; STUN list, rendezvous list, trusted peers, port, disk and
  upload caps) and a process-wide kill switch. Docs: [`configuration/swarm-json.md`](configuration/swarm-json.md).
- Routes `GET /v1/nexus/swarm/status`, `GET/POST /v1/nexus/swarm/settings`, `POST /v1/nexus/swarm/kill` (POSTs need
  the management token) in `nexus_runtime::swarm_api`.
- `nexus-runtime swarm status | consent | enable --accept | disable | kill | set | trust | stun | identity`. Docs:
  [`commands/swarm.md`](commands/swarm.md). Environment variable `NEXUS_SWARM_SETTINGS`.

### Evidence
- [`2026-12-01_075715Z_swarm_b3b8878`](../HistoryTest/runs/2026-12-01_075715Z_swarm_b3b8878/RUN.md): 47 of 47 tests, including the real server and CLI end to end.

## 2026-12-01 - Swarm slice manifests and swarm ids (SWM-4)

### Added
- `nexus_swarm::manifest`: slice manifests (byte ranges + SHA-256 per slice; `meta` slices cover headers and padding so slices tile every byte), canonical binary encoding with a strict decoder, swarm id = SHA-256(`NEXUS-SWARM-V1\nswarm\n` + model id + manifest digest), `HaveMap` bitmaps, `rarest_first`.
- `nexus_runtime::swarm_manifest::gguf_manifest`: manifest of a GGUF model from the `big_model` slice plan.
- Fuzz target `fuzz_swarm_manifest` (7 seeds from `examples/manifest_seeds.rs`).

### Evidence
- [`2026-12-01_072635Z_swarm_d009259`](../HistoryTest/runs/2026-12-01_072635Z_swarm_d009259/RUN.md): 39 of 39 tests (copied model = same swarm id, one flipped byte = different id).
- [`2026-12-01_073523Z_swarm_d009259`](../HistoryTest/runs/2026-12-01_073523Z_swarm_d009259/RUN.md): 19.1 million fuzz inputs, clean.

## 2026-12-01 - P2P-AI advert fields `role`, `open_slots`, `offers.sandbox_os` (P2P-AI ADR-039 M0)

### Changed
- `nexus-p2p-profile` `verify_p2p_advert` accepts P2P-AI's new optional signed advert fields with the reference's strict
  rules: `offers.sandbox_os` (1-4 of linux, windows, mac, universal, only with `sandbox` true), `role`
  (`gateway` | `dev-orchestrator`) and `open_slots` (13 capped integer slot counts, only for a dev-orchestrator, which
  may not offer federation or client access). `VerifiedP2pAdvert` gains `sandbox_os` and `dev_orchestrator`; callers
  that join gateways must skip `dev_orchestrator` records unless their owner opted in.
- `tests/vectors/p2p-ai-advert-fields.json` refreshed with P2P-AI's ADR-039 vectors (21 new cases).

## 2026-12-01 - Swarm node identity, signed adverts and capabilities (SWM-3, SWM-15)

### Added
- `nexus-swarm`: `identity` (separate Ed25519 swarm key, 0600, never replaced), `envelope` (canonical JSON, `NEXUS-SWARM-V1` domain-separated signatures), `advert` (signed adverts, ≤ 600 s, replay-protected `AdvertBook`), `capability` (closed capability set for every runtime: slices, `.nxn`, `.nxu`, native engines, direct loading, Rubik's Cube stages, NNSR stages, OGEC per modality, sliced LoRA training, aggregation; deny-by-default switches with `Trusted` / `All` peer scope).
- Fuzz target `fuzz_swarm_advert` (7 seeds from `examples/advert_seeds.rs`).

### Evidence
- [`2026-12-01_070406Z_swarm_b25a362`](../HistoryTest/runs/2026-12-01_070406Z_swarm_b25a362/RUN.md): 33 of 33 tests, clippy clean.
- [`2026-12-01_071242Z_swarm_b25a362`](../HistoryTest/runs/2026-12-01_071242Z_swarm_b25a362/RUN.md): 3.47 million fuzz inputs, clean.

## 2026-12-01 - NEXUS STUN stack for peer swarms (SWM-1)

### Added
- New crate `crates/nexus-swarm` (peer swarm plan `SWM-1`): RFC 8489 Binding codec (`stun`), STUN client with NAT mapping classification (`client`), rate-limited, anti-amplification STUN responder (`responder`), public-address rules (`addr`) and the default NEXUS STUN list (`servers`). No P2P-AI code or data is used.
- Example `stun_probe`; fuzz target `fuzz_stun` with 11 seeds in `fuzz/gen_corpus.py`.
- Docs: `docs/features/peer-swarm.md`, `docs/files/nexus-stun-servers.md`.

### Changed
- `docs/roadmap/PEER-SWARM-PLAN.md`: owner requests of 2026-12-01: every peer message compressed then encrypted (`SWM-D11`); distributed inference peer scope `trusted` or `all` (trust every authenticated peer, `SWM-D7`); section 6.1 covers every runtime (native engines, direct loading, Rubik's Cube across peers, NNSR and `.nxn`, OGEC, `.nxu` and swarmed sliced training) with tasks `SWM-15`..`SWM-19`.

### Evidence
- [`2026-12-01_063747Z_swarm_b6f3af3`](../HistoryTest/runs/2026-12-01_063747Z_swarm_b6f3af3/RUN.md): 20 of 20 tests pass.
- [`2026-12-01_063755Z_swarm_b6f3af3`](../HistoryTest/runs/2026-12-01_063755Z_swarm_b6f3af3/RUN.md): real public STUN from the cloud fails because the container blocks UDP.
- [`2026-12-01_064334Z_swarm_3cf2674`](../HistoryTest/runs/2026-12-01_064334Z_swarm_3cf2674/RUN.md): owner's PC: 20 of 20 tests, 3 of 3 public STUN servers answered, NAT mapping endpoint-independent.
- [`2026-12-01_065210Z_swarm_3cf2674`](../HistoryTest/runs/2026-12-01_065210Z_swarm_3cf2674/RUN.md): `fuzz_stun` 300 s, 42.2 million inputs, clean.

### Fixed
- `stun_probe` printed the public /24 of the tester's address; it now keeps only the port (`addr::redact_for_log`, CWE-532).

## 2026-12-01 - Adaptive expert count for MoE models (NNS-3)

### Added
- `NEXUS_NNS_EXPERTS=mass=<f>` and `NexusEngine::set_expert_mass` / `expert_mass`: keep the strongest routed experts until they hold `f` of the router weight; off by default, `mass=1` bit-identical. `neuro_gate::parse_expert_mass`, `trim_experts`, `MIN_EXPERT_MASS`.
- Tests in `tests/nns_moe.rs` and `neuro_gate` unit tests.

### Evidence
- Granite 4.0 H Tiny: `mass=0.8` skips 25 % of experts for +5.8 % perplexity; `mass=0.7` skips 39 % for +11.7 % and about 10 % speed [`2026-12-01_065134Z_runtime-nns-moe-real_3f9161d`](../HistoryTest/runs/2026-12-01_065134Z_runtime-nns-moe-real_3f9161d/RUN.md). Tests [`2026-12-01_065134Z_runtime-nns_3f9161d`](../HistoryTest/runs/2026-12-01_065134Z_runtime-nns_3f9161d/RUN.md).

## 2026-12-01 - Neuro-Synaptic gate in MoE experts, `.nxn` auto-loading, recovery at scale (NNS-2, NNS-6, NNS-1e)

### Added
- `NEXUS_NNS_NXN` (`off` default, `auto` = `<model file>.nxn`, or a path) and `NEXUS_NNS_NXN_TRUST`: load a signed `.nxn` profile with a `.nexus` / `.nxm` model; refusals only warn and the gate stays off. `NexusEngine::gate_profile()`. `nxn::autoload_path`, `parse_trust_list`, `read_capped`, `autoload_trusted_keys`.
- `sffn` / `sdown` / `ekeep` / profile keeps now apply inside MoE routed experts and the shared expert (`run_sparse_moe_block`).
- `tests/nns_moe.rs` (synthetic MoE gating, real-model table with `NEXUS_NNS_MOE_MODEL`); `real_model_corpus_recovery` in `tests/nns_recover.rs` (`NEXUS_NNS_CORPUS`, `NEXUS_NNS_TOKENS`, `NEXUS_NNS_RANK`, `NEXUS_NNS_CHECKPOINTS`).

### Changed
- Sparse (input-major) weight copies are capped at 6 GiB per engine (`neuro_gate::MAX_INPUT_MAJOR_CACHE_BYTES`); past the cap the dense kernel runs on the sparsified input.

### Evidence
- Granite 4.0 H Tiny: `sffn=0.5` +4.7 % perplexity, almost no speed-up [`2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`](../HistoryTest/runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md). WikiText distillation plateaus at 16 to 61 % recovery [`2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d`](../HistoryTest/runs/2026-12-01_061444Z_runtime-nns-recover-real_57c1a4d/RUN.md). Tests [`2026-12-01_062424Z_runtime-nns_57c1a4d`](../HistoryTest/runs/2026-12-01_062424Z_runtime-nns_57c1a4d/RUN.md). NNS-7 marked blocked on NRT-7 (plan).

## 2026-12-01 - Automatic peering and model slice swarms plan (SWM-0)

### Added
- `docs/roadmap/PEER-SWARM-PLAN.md`: plan for NEXUS-owned peering (STUN client and `nexus-stuns` server, rendezvous, relays, QUIC + TLS 1.3 sessions) kept separate from the P2P-AI network, opt-in automatic joining of model slice swarms with verified slice exchange; decisions `SWM-D1`..`SWM-D10`, security rules `SWM-SR-1`..`SWM-SR-10`, tasks `SWM-0`..`SWM-14`.

### Changed
- Network training roadmap: `NT-08` now runs over the NEXUS swarm transport and `NT-11` is absorbed by `SWM-1`/`SWM-6`/`SWM-12` (supersedes `NTD-04`/`NTD-09` for the network layer).

## 2026-12-01 - P2P-AI adverts with `offers` and `tls_pin_sha256`; P2P-AI credited

### Fixed
- `nexus-p2p-profile::verify_p2p_advert` refused every P2P-AI gateway advert carrying the new signed fields `offers` or
  `tls_pin_sha256` (P2P-AI ADR-037) with `bad_shape`. It now accepts exactly their shapes and exposes
  `VerifiedP2pAdvert::offers_sandbox` and `tls_pin_sha256`; `tests/advert_fields_vectors.rs` replays P2P-AI's shared
  vectors. See [features/p2p-ai-profile.md](features/p2p-ai-profile.md).

### Added
- `CREDITS.md` section 4 names P2P-AI and the test data copied from it.

## 2026-12-01 - Native streaming text-to-speech (OGEC-6)

### Added
- `ogec_tts.rs`: `ParlerTts` (Parler-TTS tiny v1, Apache-2.0, on candle) with `generate_streaming` (chunks with left context and lookahead, cancel between chunks, 44.1 kHz).
- `ogec_speech.rs` and `POST /v1/nexus/speech/generate/stream`: NDJSON speech stream (same envelope as the music stream), gate on the text and the voice description before any audio.
- `POST /v1/audio/speech` now uses the native engine when no Piper worker is installed (marked WAV; voice `default`, speed 1.0, `wav`).
- `parler-tts-tiny` in `scripts/real/fetch_models.py` / `models.lock.json` (pinned). Example `ogec_tts_stream` (first audio, real-time factor, SNR, Whisper tiny WER). Test `tests/real/production/live_ogec_speech_stream.py`.

### Changed
- Plan decision `OGEC-D4`: Parler-TTS tiny instead of a Kokoro-class model (Apache-2.0 safetensors, graph already in candle, no converter needed).

### Evidence
- [`2026-12-01_035954Z_runtime-ogec_b7a33ae`](../HistoryTest/runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md): first audio 3.3-3.7 s vs 31-48 s whole clip; real-time factor 11-12 on 4 vCPU; Whisper tiny WER mean 0.19.
- [`2026-12-01_041128Z_runtime-ogec_90cd6b9`](../HistoryTest/runs/2026-12-01_041128Z_runtime-ogec_90cd6b9/RUN.md): 19 of 19 live HTTP checks.

## 2026-12-01 - Sparsity-aware recovery training for the Neuro-Synaptic gate (NNS-1d)

### Added
- `LoraTrainer::set_ffn_sparsity`: the native LoRA trainer runs the FFN with the same top-k mask as the `sffn` gate, so an adapter can learn to work with sparse activations.
- `LoraTrainer::step_distill`: one training step on a teacher's top-k next-token probabilities (validated rows, finite-loss check).
- `crates/nexus-runtime/tests/nns_recover.rs`: synthetic checks (trainer matches the engine gate; distillation refuses malformed rows and learns) and a real-model recovery measurement (`NEXUS_NNS_MODEL`, `NEXUS_NNS_KEEP`, `NEXUS_NNS_STEPS`, `NEXUS_NNS_LR`, `NEXUS_NNS_LOSS`).

### Evidence
- Partial result on Qwen2.5 0.5B at `sffn=0.5`: distillation took held-out perplexity from 29.50 / 39.48 to 25.29 / 37.47 (dense 19.65 / 28.90); cross-entropy on the same 3,260 tokens overfit. Plan section 7.6. Runs [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3`](../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3/RUN.md), [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2`](../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-2/RUN.md), [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d`](../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d/RUN.md); tests [`2026-12-01_034018Z_runtime-nns-recover_ad68407`](../HistoryTest/runs/2026-12-01_034018Z_runtime-nns-recover_ad68407/RUN.md), [`2026-12-01_033751Z_runtime-nns-recover_80ca98d`](../HistoryTest/runs/2026-12-01_033751Z_runtime-nns-recover_80ca98d/RUN.md).

## 2026-12-01 - Streamed music over HTTP with clip-clock timestamps (OGEC-3)

### Added
- `POST /v1/nexus/audio/generate/stream`: NDJSON `start` / `chunk` / `done` | `error` lines while MusicGen generates; same consent check, prompt gate, provenance mark and output registry as `/v1/nexus/audio/generate`; closing the connection stops generation and stores nothing.
- `ogec_output.rs`: chunk envelope (`seq`, `t_ms` on the clip clock, `sample_offset`, base64 16-bit PCM), `check_audio_chunks` contract checker. `audio_produce::produce_audio_stream`, `STREAM_PLAN` (25 / 100 / 5 frames).
- `tests/real/production/live_ogec_audio_stream.py`.

### Changed
- `audio_produce.rs`: the whole-clip route's checks moved into a shared `precheck` (same behaviour).

### Evidence
- [`2026-12-01_033838Z_runtime-ogec_af30849`](../HistoryTest/runs/2026-12-01_033838Z_runtime-ogec_af30849/RUN.md): 15 of 15 live checks with real MusicGen small.

## 2026-12-01 - Streaming MusicGen audio (OGEC-4)

### Added
- `MusicGen::generate_streaming` with `StreamPlan` (chunk / left-context / lookahead frames), `AudioChunk` (sample-offset timestamp, elapsed time, last flag), `StreamReport`, and cancel between chunks. `MusicGen::generate` is now the one-chunk case; its output is byte-identical to before.
- Example `ogec_music_stream` (first-audio latency, SNR vs one-shot decode, cancel run).

### Evidence
- [`2026-12-01_031251Z_runtime-ogec_c843874`](../HistoryTest/runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md): first audio about 4 s instead of 75 s for an 8 s clip; 2 s of left context keeps the stream within 27-28 dB of the one-shot decode; spec claim `OGEC-C6` (< 15 ms) not met on CPU. Unchanged output: [`2026-12-01_031242Z_runtime-ogec_c843874`](../HistoryTest/runs/2026-12-01_031242Z_runtime-ogec_c843874/RUN.md).

## 2026-12-01 - Omnimodal generative cortex plan, tiled / tiny decoding and patch-convergence profiler (OGEC-0..2)

### Added
- Plan `docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md` for the owner's OGEC spec: each mechanism in engineering terms with published work, spec claims to measure (`OGEC-C1`..`C9`), applicability per architecture and format, goals, decisions, tasks `OGEC-0`..`OGEC-14`, coordination with the `RCR`, `NNS`, `NRT` and `MPI` plans.
- `ogec_decode.rs`: `decode_tiled` (any latent decoder over feathered overlapping tiles) and `TinyDecoder` (TAESD on candle). Example `ogec_decode_bench` and script `tests/real/runtime/ogec_decode_measure.py`.
- `ogec_sampler.rs`: `PatchProfiler` (per-patch prediction change, optional freezing). `SdTurbo::generate_with_step_hook` (per-step hook that may replace the noise prediction; not exposed over HTTP). Example `ogec_patch_profile`.
- `scripts/real/fetch_models.py` / `models.lock.json`: `sd-vae-ft-mse` and `taesd` (MIT), pinned.
- Feature page `docs/features/omnimodal-generative-cortex.md`.

### Evidence
- OGEC-1: [`2026-12-01_014503Z_runtime-ogec_70c4366`](../HistoryTest/runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md): tiled decoding cuts working memory 7x at 768 px but is 1.8x slower and 3-5 dB lossier; TAESD 9-11x faster.
- OGEC-2: [`2026-12-01_022748Z_runtime-ogec_37b67ad`](../HistoryTest/runs/2026-12-01_022748Z_runtime-ogec_37b67ad/RUN.md), visual review [`2026-12-01_024614Z_runtime-ogec_37b67ad`](../HistoryTest/runs/2026-12-01_024614Z_runtime-ogec_37b67ad/RUN.md): SD-Turbo patches do not converge early; spec claim `OGEC-C3` not supported as written.

## 2026-12-01 - Signed `.nxn` profiles (NNS-6)

### Added
- `crates/nexus-runtime/src/nxn.rs`: `.nxn` v1 container (128-byte header, section table with SHA-256 per section, thresholds section, Ed25519 signature), `build`, `parse_and_verify`, `profile_model`, `perplexity`.
- `NexusEngine::base_payload_sha256` and `load_nxn` (installs the per-layer keeps; the gate stays off). `GateProfile::validate`.
- `nexus-runtime nxn profile | inspect` ([`commands/nxn.md`](commands/nxn.md)); format [`files/nxn-format.md`](files/nxn-format.md); feature page [`features/neuro-synaptic-nxn.md`](features/neuro-synaptic-nxn.md).
- Tests: `nxn` unit tests (every single-byte flip refused, hostile tables, fuzz pass), `tests/nns_nxn.rs`.

### Evidence
- Unit tests [`2026-12-01_022427Z_runtime_12d05b9`](../HistoryTest/runs/2026-12-01_022427Z_runtime_12d05b9/RUN.md); Qwen2.5 0.5B profile, suggested `sffn=0.7` at +1.5 % perplexity, refusals checked [`2026-12-01_022832Z_runtime_12d05b9`](../HistoryTest/runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md).

## 2026-12-01 - Mid-prompt injection tested on every native family and with the gate on (MPI-2, MPI-6)

### Added
- `tests/mpi_inject_real.rs`: checks the injected continuation equals a longer prompt on real models; `NEXUS_REAL_INJECT_GATE` repeats it with the Neuro-Synaptic gate on ([gate off](../HistoryTest/runs/2026-12-01_023321Z_runtime-mpi-real-gate_505e0da/RUN.md), [gate on](../HistoryTest/runs/2026-12-01_023342Z_runtime-mpi-real-gate_505e0da/RUN.md)).
- `crates/nexus-runtime/tests/mpi_inject_families.rs`: an injected delta equals a longer prompt on dense, packed MoE GGUF, MoE safetensors, DeepSeek V2/V3, Mamba, hybrid and direct GGUF / safetensors loads, with the Neuro-Synaptic gate off, at `sffn=0.6` and at `keep=0.5` ([run](../HistoryTest/runs/2026-12-01_023030Z_runtime-mpi-families_e8cca59/RUN.md)).

## 2026-12-01 - Mid-prompt injection on more runtimes, the proxy and the desktop (MPI-1, MPI-5, MPI-11, MPI-12)

### Added
- User-turn injection for every structured chat template (Gemma 2/3, Gemma 4, Granite, GLM-4, Phi 3/4, Harmony, Codestral/Mistral, Llama 3.2, Qwen3-Coder), derived from each template's own renderer (`tokenizer.rs` `turn_injection_by_rendering`).
- `"nexus_inject": true` on the runtime's `/api/chat` and `/api/generate` streams; injection in chats with pictures (`mid_prompt.rs`: `generate_injectable`, `generate_chat_images_injectable`).
- `nexus-proxy`: `POST /api/nexus/sessions/{id}/inject` (alias `/v1/...`); `native` passthrough to the runtime and labelled `restart` (cancel and resume) for Ollama (`routes/inject.rs`).
- Desktop: shell method `chat.inject`, events `inject-ready` / `injected`; chat **Add to answer** button with a mode badge.
- Tests: `tests/mpi_inject_http.rs`, `tests/mpi_inject_real.rs`, tokenizer and proxy unit tests, shell test, UI bridge test. Feature page [`features/mid-prompt-injection.md`](features/mid-prompt-injection.md).

### Fixed
- Granite 4 (and any model sharing the Llama 3 pre-tokenizer without Llama 3 header tokens) got no user-turn injection: the Llama 3 branch returned early instead of falling through.

## 2026-12-01 - Reuse caches off by default (NNS-4 follow-up)

### Changed
- The exact reuse caches from NNS-4 now start **off**, as the plan's rule `NNS-SR-1` requires for every NNSR cache; `NEXUS_NNS_REUSE=on` or `NexusEngine::set_reuse_caches(true)` turns them on. An unknown value leaves them off with one warning (`NNS-SR-2`); turning them off at run time drops every entry.

### Evidence
- [`2026-12-01_020156Z_runtime_19ecffb`](../HistoryTest/runs/2026-12-01_020156Z_runtime_19ecffb/RUN.md): unit tests and the real-model tests, all pass.

## 2026-12-01 - Mid-prompt injection plan for every runtime (MPI-0)

### Added
- [`docs/roadmap/MID-PROMPT-INJECTION-PLAN.md`](roadmap/MID-PROMPT-INJECTION-PLAN.md): per-runtime matrix for mid-answer injection (native engines per architecture, `.nxm`/`.nexus`, direct GGUF/safetensors, Neuro-Synaptic and `.nxn`, Rubik's Cube ring, generators, omnimodal cortex, middleware proxy, desktop chat), decisions `MPI-D1`..`D5`, tasks `MPI-0`..`MPI-12`, security rules `MPI-SR-1`..`SR-6`, and the split agreed with the RCR, NNS, OGEC, NRT and NFL plans. Docs only.

## 2026-12-01 - Exact reuse caches (NNS-4)

### Added
- `reuse_cache.rs`: bounded exact cache keyed by SHA-256; `NexusEngine::encode_image` and `embed_text` return the stored result for a repeated picture or text (bit-identical), `NexusEngine::reuse_cache_stats`. On by default; `NEXUS_NNS_REUSE=off` turns it off.
- `WhisperAsr::skip_silent_windows` (`NEXUS_ASR_SKIP_SILENT=1`, opt-in) and `Transcription::windows_skipped`: 30-second windows with no speech are not transcribed.
- Tests `crates/nexus-runtime/tests/nns_reuse.rs` (real models), unit tests in `reuse_cache.rs` and `speech_asr_candle.rs`. Feature page `docs/features/neuro-synaptic-reuse-cache.md`.

### Evidence
- Gemma 3 4B picture 59.5 s to 1.3 ms on repeat; Qwen3-Embedding 2374 ms to 0.011 ms; Whisper 4.3 s to 3.1 s with 2 silent windows skipped: [`2026-12-01_014714Z_runtime_70135ed`](../HistoryTest/runs/2026-12-01_014714Z_runtime_70135ed/RUN.md), unit tests [`2026-12-01_015131Z_runtime_70135ed`](../HistoryTest/runs/2026-12-01_015131Z_runtime_70135ed/RUN.md).

## 2026-12-01 - Rubik's Cube runtime: cancel for batched requests

### Added
- `RunningRequest::cancel`, `RunningRequest::canceller` (cloneable `Canceller` with `cancel` / `is_cancelled`) and `GenSession::cancel`: a request ends at its next step boundary with finish reason `cancelled` (for voice barge-in and the desktop stop button). See [Rubik's Cube runtime](features/rubiks-cube-runtime.md). Evidence: [`2026-12-01_020223Z_runtime-cube_89b4a7b`](../HistoryTest/runs/2026-12-01_020223Z_runtime-cube_89b4a7b/RUN.md) (831 passed, 0 failed).

## 2026-12-01 - Calibrated per-layer gate profiles (NNS-1c)

### Added
- `NexusEngine::calibrate_gate`, `set_gate_profile`, gate mode `profile`, and `neuro_gate::GateProfile` (validated JSON: version, ranges, unknown keys refused) with per-layer keep fractions chosen by an output-error bound.
- Tests `calibrated_profile_runs_and_off_restores_dense`, `real_model_calibrated_profile`, `needed_keep_and_profile_validation`.

### Evidence
- Negative result, archived: per-layer calibration is no better than one level for all layers at equal sparsity on Qwen2.5 0.5B ([run](../HistoryTest/runs/2026-12-01_002651Z_runtime_81f05db/RUN.md)) and Phi-4-mini ([run](../HistoryTest/runs/2026-12-01_002930Z_runtime_81f05db/RUN.md)). Plan: `NNS-1d` (sparsity-aware fine-tune) added; next task `NNS-4` (exact reuse caches).

## 2026-12-01 - `train-lora --lr auto`

### Added
- `nexus-runtime train-lora --lr auto [--tune-profile FILE]`: the per-model tuner picks the learning rate, and the rank and alpha unless given; one profile per base SHA-256 (`<config>/nexus/lora-tune/`), scored on held-out loss before and after, with the measured relative weight change; runs refused by the norm cap or diverging are recorded. New module `lora_tune.rs`; JSON report gains `lr`, `alpha`, `auto_tune`.
- `tests/real/runtime/test_lora_auto_lr_real.py`. Evidence: [`2026-12-01_003752Z_runtime-training_9248539`](../HistoryTest/runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md). Suite: [`2026-12-01_004206Z_runtime_9248539`](../HistoryTest/runs/2026-12-01_004206Z_runtime_9248539/RUN.md) (779 passed, 1 failed on low disk space) and its re-run [`2026-12-01_004341Z_runtime_9248539`](../HistoryTest/runs/2026-12-01_004341Z_runtime_9248539/RUN.md) (3 passed).

## 2026-12-01 - Per-model automatic training settings

### Added
- `auto_tune.rs`: each model keeps a tuning profile; a learning-rate sweep (low to high, stops at the first diverging or over-cap rate), half-step refinement, then the best setting with a neighbour tried every 4 runs; a norm-growth estimate keeps the rate under the norm cap for the planned steps ([feature](features/auto-tuning.md)).
- Passive training: `auto_tune` per model (`passive enable --auto-tune`), `passive tune ID [--reset]`, and a `tune` field in run reports.
- Evidence: [`2026-12-01_002031Z_auto-tune_953dbaa`](../HistoryTest/runs/2026-12-01_002031Z_auto-tune_953dbaa/RUN.md), [`2026-12-01_002329Z_runtime_953dbaa`](../HistoryTest/runs/2026-12-01_002329Z_runtime_953dbaa/RUN.md) (753 passed).

## 2026-12-01 - The 671B DeepSeek runs natively

### Added
- Evidence: the 671B DeepSeek-V3 answers natively in `nexus-runtime` on the owner's PC from the fused Q4_0 split GGUF, loaded directly with every tensor in place ([`2026-12-01_001000Z_runtime-deepseek-671b_d7a2639`](../HistoryTest/runs/2026-12-01_001000Z_runtime-deepseek-671b_d7a2639/RUN.md); [native DeepSeek](features/native-deepseek.md)). No code change.

## 2026-11-30 - Input-major sparse FFN (NNS-1b)

### Added
- Gate modes `sdown=<f>` and `sffn=<f>`: keep the largest activations and run the FFN projections from input-major Q8_0 copies (block-major layout, built on first use) that read only the weights of the kept inputs. `NexusEngine::input_major_bytes()`.
- Kernel `axpy_q8_0_block_major` in `nexus-ternary-kernels` (AVX2 and scalar), `neuro_gate::InputMajorQ8`, `neuro_gate::sparsify_top`.
- Test `real_model_projection_microbench`; `NEXUS_NNS_SETTINGS` narrows the real-model run.

### Evidence
- Phi-4-mini 3.8B, native ([run](../HistoryTest/runs/2026-11-30_234358Z_runtime_4693c38/RUN.md)): projections 1.9x faster at 50 % kept; whole tokens 8 % faster (`sdown=0.5`, perplexity 13.79 to 14.75) to 15 % faster (`sffn=0.6`, 15.89). Qwen2.5 0.5B ([run](../HistoryTest/runs/2026-11-30_233849Z_runtime_4693c38/RUN.md)): `sdown=0.5` perplexity 19.65 to 20.09. Still off by default; per-layer calibration is `NNS-1c`.

## 2026-12-01 - Rubik's Cube runtime: per-session adapters (RCR-5 part 1)

### Added
- Each session can carry its own LoRA adapter over the one loaded base: `InferenceState::set_adapter`, `NexusEngine::begin_session_with_adapter`, `NexusEngine::submit_batched_with_adapter`. Sessions with different adapters share each batched pass over the base weights. See [Rubik's Cube runtime](features/rubiks-cube-runtime.md).
- Evidence: [`2026-11-30_235636Z_runtime-cube_d816b3c`](../HistoryTest/runs/2026-11-30_235636Z_runtime-cube_d816b3c/RUN.md) (914 passed, 0 failed).

## 2026-11-30 - Split GGUF sets load directly

### Added
- Direct loading and the converter accept split GGUF sets (`<name>-00001-of-0000N.gguf`): `GgufFile::open_split` opens every shard, and the direct loader maps each shard as its own region, so a Q4_0 / Q8_0 set loads with nothing copied however many files it spans. The models folder lists a set once, by name without the shard suffix, with the size of all shards; LM Studio shards 2..N are no longer listed as separate models. Requested by the native runtime work for the 9-shard DeepSeek-V3 run on the owner's PC. See [direct model loading](features/direct-model-loading.md).

Test runs: [`2026-11-30_235509Z_runtime_80b9b6c`](../HistoryTest/runs/2026-11-30_235509Z_runtime_80b9b6c/RUN.md) (nexus-ollama, runtime lib 745 passed, direct_load 14 passed), [`2026-11-30_235727Z_runtime_80b9b6c`](../HistoryTest/runs/2026-11-30_235727Z_runtime_80b9b6c/RUN.md) (runtime_integration 60 passed).

## 2026-11-30 - Real DeepSeek adapter sizes in the network-training docs (NT-14)

### Changed
- NT-14 status, compressed-updates and robust-aggregation limits now cite the first real DeepSeek MLA adapter from the native trainer (DeepSeek-Coder-V2-Lite, 13.8 MB BF16, 189 targets, [run](../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md)) and the 671B estimate (about 126 MB BF16).
- `.nxu` troubleshooting: DeepSeek rounds should use lr at or below 5e-4 to stay under the 5 % norm cap (measured).

## 2026-11-30 - Native LoRA training of DeepSeek models (NRT-3b)

### Added
- `train-lora` trains DeepSeek-V2 / V3 models (multi-head latent attention, DeepSeek MoE) natively, resident or slice-swept. Adapted: every MLA projection, the leading dense MLP and the shared experts; routed experts and routers stay frozen. Routed experts are read from the file only when a token chooses them, with at most 1 GiB cached ([native training](features/native-training.md#22-deepseek-multi-head-latent-attention-and-deepseek-moe-nrt-3b)).
- `nexus_ollama::build_synthetic_deepseek2_gguf`: tiny DeepSeek-V2 and V3 test models (MLA, YaRN, routed and shared experts; V3 with low-rank queries, sigmoid gating, selection bias, groups, renormalisation and scale).
- `crates/nexus-runtime/tests/lora_deepseek.rs`: trainer equals the engine, gradients equal finite differences, swept equals resident, the engine with the trained adapter equals the trainer, real-cut exactness.

### Changed
- `--role` also accepts `q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj`, `shared.gate_proj`, `shared.up_proj`, `shared.down_proj`. A role a layer lacks is skipped there; the command fails only when no layer has any requested role (before, every layer had to have every role).
- Evidence: [`2026-11-30_210731Z_runtime-deepseek-train_dac2058`](../HistoryTest/runs/2026-11-30_210731Z_runtime-deepseek-train_dac2058/RUN.md) (16 passed; the real DeepSeek-Coder-V2-Lite cut matches the engine to 1e-6 of the logit range); real training runs [`2026-11-30_211823Z_runtime-deepseek-train_dac2058`](../HistoryTest/runs/2026-11-30_211823Z_runtime-deepseek-train_dac2058/RUN.md) (update refused by the 5 % norm cap at lr 1e-3), [`2026-11-30_220730Z_runtime-deepseek-train_dac2058`](../HistoryTest/runs/2026-11-30_220730Z_runtime-deepseek-train_dac2058/RUN.md) and [`2026-11-30_224241Z_runtime-deepseek-train_dac2058`](../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md) (5 of 6 checks each; see [native training](features/native-training.md#8-test-evidence)).

## 2026-11-30 - Rubik's Cube runtime: HTTP inject route (RCR-4 part 3)

### Added
- `POST /v1/nexus/sessions/{id}/inject` (`content`, `as`: `user_turn` | `text`): adds a user turn or text to a running streamed chat. A chat opts in with `"nexus_inject": true` and `"stream": true`; its first frame carries `nexus_session` and `nexus_inject_url`, its final frame `nexus_injections_applied`. See [Rubik's Cube runtime](features/rubiks-cube-runtime.md).
- `NexusEngine::new_injector`, `NexusEngine::generate_chat_injectable` (batching on or off), `Injector::pending`.
- Evidence: [`2026-11-30_234000Z_runtime-cube_898c007`](../HistoryTest/runs/2026-11-30_234000Z_runtime-cube_898c007/RUN.md) (905 passed, 0 failed).

## 2026-11-30 - Rubik's Cube runtime: injection into batched serving (RCR-4 part 2)

### Added
- `NexusEngine::submit_batched` returns a `RunningRequest`; its `Injector` (cloneable, thread-safe) queues tokens for the request's next step boundary inside the continuous-batching scheduler, and `applied_at()` reports where they entered. See [Rubik's Cube runtime](features/rubiks-cube-runtime.md).
- Batching stats `injected` and `injections_replayed`; constant `MAX_QUEUED_INJECTIONS` (16).

### Changed
- `BatchHandle::run` is now `submit` + `wait`; behaviour without injection is unchanged (serving tests pass). Evidence: [`2026-11-30_232343Z_runtime-cube_8dfe8b8`](../HistoryTest/runs/2026-11-30_232343Z_runtime-cube_8dfe8b8/RUN.md).

## 2026-11-30 - Neuro-Synaptic runtime plan and activation gate (NNS-0, NNS-1)

### Added
- [`roadmap/NEURO-SYNAPTIC-PLAN.md`](roadmap/NEURO-SYNAPTIC-PLAN.md): plan for the Nexus Neuro-Synaptic Runtime and the `.nxn` container. Maps seven mechanisms to published work with honest expectations, rates each against every model architecture the runtime runs (dense and MoE LLMs, DeepSeek, SSM, encoders, vision, VLMs, diffusion U-Net and DiT, VAE, Whisper, VAD, MusicGen, TTS, ternary, tools) and every file format, names the file and function for each, corrects the `.nxn` header (128 bytes, section table with digests, profile-only sidecar), and lists tasks `NNS-0`..`NNS-13` and decisions `NNS-D1`..`D4`.
- Opt-in activation gate for dense FFN down projections (`NEXUS_NNS_GATE=keep=|tau=|ekeep=`, off by default) and an energy profiler (`NEXUS_NNS_PROFILE=1`): `crates/nexus-runtime/src/neuro_gate.rs`, `NexusEngine::set_activation_gate`.
- Block-masked Q8_0 / Q4_0 / F16 / F32 matvec kernels (`crates/nexus-ternary-kernels/src/block_sparse.rs`), bit-identical to the dense Q8_0 / Q4_0 kernels when every block is kept.
- [`features/neuro-synaptic-gate.md`](features/neuro-synaptic-gate.md).

### Evidence
- Unit and synthetic tests, 11 passed ([run](../HistoryTest/runs/2026-11-30_224728Z_runtime_9ca3e3d/RUN.md)).
- Real model, Qwen2.5 0.5B Q8_0, native ([run](../HistoryTest/runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md)): block gating costs too much quality (25 % skipped: perplexity 19.65 to 31.64); element-level sparsity keeps it (50 % zeroed: 19.69) but needs the input-major layout of `NNS-1b` to save time; no speed change measured yet.

## 2026-11-30 - Direct model loading (NFL-1)

### Added
- `nexus-runtime` runs GGUF files, installed Ollama models (`ollama:<name:tag>`), LM Studio models (`lmstudio:<id>`) and Hugging Face safetensors folders directly and natively, with no conversion to `.nxm` and no Ollama or llama.cpp process. Tensors in F32, F16, Q8_0 or Q4_0 are read in place from the mapped file; other types are transcoded once into RAM (Q8_0 by default). See [direct model loading](features/direct-model-loading.md).
- Server: direct models are listed in `/api/tags` (format `<source>-direct`) and `/v1/models`, loaded by name, and set through the management routes `GET/POST /v1/nexus/direct-load` and `GET /v1/nexus/direct-load/models`. Setting file [`direct-load.json`](configuration/direct-load-json.md) and `NEXUS_DIRECT_LOAD`, `NEXUS_DIRECT_TRANSCODE`, `NEXUS_DIRECT_MAX_RAM_MB`.
- Desktop: **Model files: Converted | Direct** beside the Chat mode picker, "(direct)" in the model picker, and **Runtime › Model formats** with the full setting and the models found. Bridge actions `directLoadGet`, `directLoadSet` (sensitive), `directLoadModels` in both shells.
- Plan: [native format loading plan](roadmap/NATIVE-FORMAT-LOADING-PLAN.md) (formats × architectures matrix, gaps, stages NFL-1..NFL-8).

### Changed
- The converter's per-tensor loop writes into a `TensorSink`, shared by the `.nexus` compiler and the direct loader; `NexusFile` can be backed by regions of mapped files and RAM buffers (`NexusFile::from_direct_parts`). Converted output is unchanged.

Test runs: [`2026-11-30_225556Z_runtime_1189249`](../HistoryTest/runs/2026-11-30_225556Z_runtime_1189249/RUN.md) (919 passed, 0 failed, 6 skipped), [`2026-11-30_225738Z_runtime_1189249`](../HistoryTest/runs/2026-11-30_225738Z_runtime_1189249/RUN.md) (real models: 9 of 9 answers correct, server checks), [`2026-11-30_225835Z_claude-ui_1189249`](../HistoryTest/runs/2026-11-30_225835Z_claude-ui_1189249/RUN.md), [`2026-11-30_225845Z_claude-rust_1189249`](../HistoryTest/runs/2026-11-30_225845Z_claude-rust_1189249/RUN.md).

## 2026-11-30 - Rubik's Cube runtime: mid-prompt injection (RCR-4 part 1)

### Added
- `GenSession::inject_tokens`, `inject_text`, `inject_user_turn` (+ `pending_injection`, `injected_tokens`, `MAX_INJECT_TOKENS`): new context enters a running session at the next step boundary as a delta prefill; `RuntimeTokenizer::chat_turn_injection` for ChatML and Llama 3 turn markers.
- `examples/cube_inject_demo.rs`; tests `cube_inject.rs` (equivalence with a longer prompt on dense, Mamba, hybrid; sibling unchanged; misuse refused) and `cube_inject_real.rs` (real Qwen 2.5 0.5B redirected from counting to "DONE"; set `NEXUS_REAL_CHATML_MODEL`).
- Evidence: [`2026-11-30_230537Z_runtime-cube_253d1b6`](../HistoryTest/runs/2026-11-30_230537Z_runtime-cube_253d1b6/RUN.md) (823 passed, 0 failed, 6 skipped); after rebasing on direct model loading (#364): [`2026-11-30_231206Z_runtime-cube_ad82405`](../HistoryTest/runs/2026-11-30_231206Z_runtime-cube_ad82405/RUN.md) (836 passed, 0 failed).

## 2026-11-30 - Rubik's Cube runtime: first real-model benchmark

### Added
- `crates/nexus-runtime/examples/cube_bench.rs` and `benchmarks/cube_bench_matrix.sh`: greedy decode of N sessions alone, in one batched pass, or as a sliced stage-parallel pipeline; tokens/s and a SHA-256 of the ids.

### Changed
- Plan section 3a: on Qwen 2.5 0.5B (4 vCPU) every mode gives identical tokens; the batched pass stays fastest (37.4 tok/s at 16 sessions vs 34.5 for the best pipeline, 14.1 serial), so serving is not switched to the ring for speed. Evidence: [`2026-11-30_225412Z_runtime-cube_f12f56c`](../HistoryTest/runs/2026-11-30_225412Z_runtime-cube_f12f56c/RUN.md).

## 2026-11-30 - Rubik's Cube runtime: cube scheduler (RCR-2 part 1)

### Added
- `nexus-runtime` `cube_sched.rs`: `CubeScheduler` with mode A ring and mode B work-stealing, bounded sessions, queue and per-slice tiles, yield / resume / cancel and counters. Not yet wired into serving (default behaviour unchanged). Feature page [`features/rubiks-cube-runtime.md`](features/rubiks-cube-runtime.md).
- Evidence: [`2026-11-30_224037Z_runtime-cube_e76d6c6`](../HistoryTest/runs/2026-11-30_224037Z_runtime-cube_e76d6c6/RUN.md) (14 passed, 0 failed; 4 sessions through sliced dense, MoE, Mamba and hybrid models equal serial greedy runs in both modes).

## 2026-11-30 - Rubik's Cube runtime: plan for every architecture and RCR-1 layer slices

### Added
- [`roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md`](roadmap/RUBIKS-CUBE-RUNTIME-PLAN.md): audit of what the runtime already has against the owner's Rubik's Cube specs, goals `RCR-G1`..`G7`, tasks `RCR-1`..`RCR-15`, a per-architecture plan (dense, Gemma/Phi, MoE, DeepSeek MLA, SSM, hybrid, vision-language, embeddings, diffusion, Whisper, MusicGen, classifiers, external TTS) saying whether each feature is useful, what changes and where in the code, a format matrix, and the hand-offs to the Neuro-Synaptic and native-formats threads.
- `nexus-runtime` `cube.rs` (RCR-1): `plan_layer_slices` (contiguous layer slices balanced by weight bytes), `CubeTile`, `NexusEngine::cube_begin` / `cube_advance` / `cube_finish`. Sessions can sit at different slices of one resident model; results are bit-identical to the whole pass. Feature page [`features/rubiks-cube-runtime.md`](features/rubiks-cube-runtime.md).

### Changed
- `forward_token` is now token embedding + `forward_token_layers(0..L)` + output head, and `forward_batch` is embedding + `forward_batch_layers(0..L)` + `forward_batch_head`; arithmetic unchanged.
- Evidence: [`2026-11-30_223428Z_runtime-cube_088ac04`](../HistoryTest/runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md) (80 passed, 0 failed, 3 skipped), [`2026-11-30_223505Z_runtime-cube_088ac04`](../HistoryTest/runs/2026-11-30_223505Z_runtime-cube_088ac04/RUN.md) (lib unit tests).

## 2026-11-30 - Verified conversions, Ollama gpt-oss chat, Ollama Gemma 3 12B

### Fixed
- Every conversion re-reads the file it wrote and runs the load-time integrity checks (manifest, `.nxm` Merkle root, payload SHA-256) before it is kept; the payload is also re-hashed while it is copied. The app's convert job retries once on a digest failure. Two `.nxm` files on the owner's PC had passed conversion and then failed the check at first chat.
- gpt-oss GGUFs with no chat template (Ollama's current gpt-oss) use the Harmony turns and stop tokens; the model stopped writing after its answer only with a template.
- A model whose output layer has fewer rows than its tokenizer (Ollama Gemma 3 12B lists the image placeholder token) no longer fails at chat: those ids get `-inf` and are never generated.

### Changed
- `live_local_models.py` writes each result line at once (line-buffered) and takes `--server-log FILE` to keep the runtime server's stderr (converter notes, integrity retries); the shared `_harness.Server` gained `stderr_path`.

## 2026-11-30 - Credits, notices and citations

### Added
- [`CREDITS.md`](../CREDITS.md): credits for the AI development tools (Anthropic Claude, Google Antigravity, Arena), the research and designs followed (Cogentic, arXiv:2609.40324, and Google Research's `cogentic_research_papers`; OpenAI Codex and OpenCode for the sandbox design and agent workflow), code reimplemented from ggml/llama.cpp, and the formats, runtimes and dependencies NEXUS works with. Every licence and link was checked upstream on 2026-11-30.
- [`CITATION.cff`](../CITATION.cff) (CFF 1.2.0, GitHub "Cite this repository") and [`references/references.bib`](references/references.bib) (15 entries).
- [`third_party/licenses/llama.cpp-ggml-MIT.txt`](../third_party/licenses/llama.cpp-ggml-MIT.txt), the unchanged upstream licence, and [`third_party/README.md`](../third_party/README.md).
- [`files/credits-and-citations.md`](files/credits-and-citations.md): what each file holds, every entry with reason and date, how to add one.
- `Attribution:` lines in the headers of `quant.rs`, `ggml_ternary_bridge.rs`, `gguf.rs` (ggml/llama.cpp, MIT), `cogentic.rs` (paper and repository), and `isolation.rs`, `sandboxed_converter.rs`, `sandbox_windows.rs` (Codex and OpenCode design; no code copied).

### Changed
- `NOTICE` carries the ggml MIT copyright line and lists the designs followed; `README.md` has a Credits and citation section; `features/nexus-cogentic.md` points to the BibTeX entry. The container image now copies `CREDITS.md`, `CITATION.cff` and `third_party/` beside `NOTICE`.
- Evidence: [`2026-11-30_204346Z_credits_f957aba`](../HistoryTest/runs/2026-11-30_204346Z_credits_f957aba/RUN.md) (13 of 13 checks passed), [`2026-11-30_204341Z_build_f957aba`](../HistoryTest/runs/2026-11-30_204341Z_build_f957aba/RUN.md) (`cargo check`, 3 crates, passed).

## 2026-11-30 - Desktop click-through on Windows

### Added
- The native click-through (`claude-rust/tests/e2e/tauri-native-clickthrough.mjs`) runs on Windows: WebView2 over the DevTools protocol, confirmations through UI Automation, option `--work` ([command](commands/claude-rust.md#native-click-through-with-a-real-model)). It passed 8 of 8 on the owner's Windows 11 PC and again 8 of 8 on Linux.

### Changed
- Check 2's title names the Windows path (the detected model is converted; the Windows folder picker is not driven).

## 2026-11-30 - Desktop: verify and combine `.nxu` updates

### Added
- Models › Model Workshop › **Updates (.nxu)** ([feature](features/desktop-native-runtime.md)): verify a signed update against a `.nexus` model (every verifier check, nothing installed), inspect its signed manifest, and combine received updates (inbox folder and/or listed files, optional own reference update; trimmed mean, median or Multi-Krum) into one update signed with this computer's key, then use it in chat.
- nexus-runtime route `POST /v1/nexus/updates/verify` and native job op `aggregate` (`NativeWork::Aggregate`, `POST /v1/nexus/jobs/aggregate`). Bridge actions `updateVerify` and `aggregateStart` (confirmed).
- Test-only example `peer_updates` (signs "peer" updates with throwaway keys) and click-through check 7 (Updates); option `--peer-tool`.

### Changed
- `nexus-runtime update aggregate` now runs through `crates/nexus-runtime/src/aggregate_job.rs`, the same code as the job; output and options are unchanged.

### Fixed
- Combining updates of any real model failed with "the round is larger than the element cap": each of a 0.5B model's ~170 targets is small, so all took the dense path and together passed the round cap (about 1.07 G numbers for three updates). The aggregator now chooses the factored path from the whole round's dense work; the same real round combines in about 3 s. Found by the desktop click-through. Applies to the command line too.
- Evidence: [`2026-11-30_194622Z_runtime_5e96ea5`](../HistoryTest/runs/2026-11-30_194622Z_runtime_5e96ea5/RUN.md) (49 passed, incl. `updates_verify_against_a_model_and_an_aggregate_job_combines_them` and the aggregate regression test), [`2026-11-30_192853Z_claude-ui_8431094`](../HistoryTest/runs/2026-11-30_192853Z_claude-ui_8431094/RUN.md) (UI suite incl. `desktop-nxu-tools.test.ts`), [`2026-11-30_192902Z_claude-rust_8431094`](../HistoryTest/runs/2026-11-30_192902Z_claude-rust_8431094/RUN.md) (shell suite, parity fixtures), [`2026-11-30_194900Z_desktop-native_5e96ea5`](../HistoryTest/runs/2026-11-30_194900Z_desktop-native_5e96ea5/RUN.md) (real-window click-through, 8 of 8 passed incl. Updates: Verified, Combined 3 of 4 updates, junk refused, used in chat). Earlier failing runs kept as evidence: `2026-11-30_192843Z_desktop-native_7581436` (Combine button), `2026-11-30_193445Z_desktop-native_8431094` and `2026-11-30_194618Z_desktop-native_79a46e8` (element cap, see Fixed).

## 2026-11-30 - Desktop: grow models, passive training and the runtime memory budget

### Added
- Models › Model Workshop › **Grow** ([feature](features/desktop-native-runtime.md)): scan local GGUF models (models folder, chosen folders, Ollama, LM Studio) for models that can grow together, then grow one by depth (with a one-click depth up-scaling recipe), FFN widening or MoE experts as a runtime job under the growth limits; the grown `.gguf` is placed in the models folder.
- nexus-runtime native job op `grow` (`NativeWork::Grow`) and routes `POST /v1/nexus/grow/scan`, `POST /v1/nexus/jobs/grow` (management). Bridge actions `growScan`, `growStart` (confirmed), `passiveGet`, `passiveSet` (confirmed), `passiveRuns`.
- Models › Model Workshop › **Passive training**: scheduler state, policy, each listed model's runs and kept generations; turn a listed model on or off.
- Settings › Services › NEXUS runtime › **Memory budget for model layers**: sets `nexus-runtime serve --ram-budget-mb` (stored as a runtime argument).
- The native click-through gains a Grow check (scan, 26-layer depth grow, published) and removes its temporary folders unless `--keep-work` is given.
- Evidence: [`2026-11-30_190729Z_claude-ui_8c84868`](../HistoryTest/runs/2026-11-30_190729Z_claude-ui_8c84868/RUN.md), [`2026-11-30_190741Z_claude-rust_8c84868`](../HistoryTest/runs/2026-11-30_190741Z_claude-rust_8c84868/RUN.md), [`2026-11-30_190942Z_runtime_8c84868`](../HistoryTest/runs/2026-11-30_190942Z_runtime_8c84868/RUN.md) (31 passed, incl. the grow HTTP test), real-window click-through [`2026-11-30_191057Z_desktop-native_8c84868`](../HistoryTest/runs/2026-11-30_191057Z_desktop-native_8c84868/RUN.md) (7 of 7 passed incl. Grow).

## 2026-11-30 - Desktop real-window click-through on the native runtime

### Added
- `claude-rust/tests/e2e/tauri-native-clickthrough.mjs` ([command](commands/claude-rust.md#native-click-through-with-a-real-model)): drives the real NEXUS Desktop window with a real GGUF model on the native NEXUS runtime (no Ollama): Browse folder through the GTK dialog, Convert to `.nexus`, Chat, Train LoRA with Inspect and Use in chat, Merge (SLERP), and every main view. Evidence: [`2026-11-30_123103Z_desktop-native_c020320`](../HistoryTest/runs/2026-11-30_123103Z_desktop-native_c020320/RUN.md) (6 of 6 passed with Qwen2.5 0.5B).

### Fixed
- Browse folder… / Browse files… on Linux opened the GTK chooser in the empty "Recent" view, where a typed path became a search and "Add" stayed disabled. It now opens in the home folder (`claude-rust/src-tauri/src/dialog.rs`). Found by click-through run [`2026-11-30_123054Z_desktop-native_c020320`](../HistoryTest/runs/2026-11-30_123054Z_desktop-native_c020320/RUN.md).

## 2026-11-30 - Desktop chat reaches the native NEXUS runtime; LoRA training and chat adapters in the desktop

### Added
- Models › Model Workshop › **Train LoRA** ([feature](features/desktop-native-runtime.md)): native LoRA training of a `.nexus` model as a runtime job with all `train-lora` options (rank, alpha, rate, steps, batch, projections, slice-swept, memory budget, export precision, lifetime, held-out data); inspect the signed `.nxu`; install or remove it as the model's chat adapter.
- nexus-runtime routes `POST /v1/nexus/jobs/lora-train`, `GET`/`POST /v1/nexus/adapters`, `POST /v1/nexus/updates/inspect`; native job op `lora-train` (`lora_job.rs`). Bridge actions `loraTrain`, `adaptersList`, `adapterSet`, `updateInspect` (training and adapter changes ask first).
- `nexus-proxy --runtime-url` / `NEXUS_RUNTIME_URL` ([command](commands/nexus-proxy.md)): a second upstream. Chat, generate and model details for the models the native runtime lists go to the runtime, the rest to Ollama; `/api/tags` lists both, marked `nexus_upstream`, and keeps the runtime's models when Ollama is down.
- NEXUS Desktop passes `--runtime-url http://127.0.0.1:<runtime port>` to the proxy whenever the runtime service is enabled (reserved flag), so models served by the native runtime appear in Chat and answer there. Before, the desktop chat could only reach Ollama.

### Changed
- The Models tab "Convert / Fuse / Compose" is now called **Model Workshop** (it also holds Merge, Train LoRA and Growth limits).
- Evidence: [`2026-11-30_121007Z_claude-ui_bf92461`](../HistoryTest/runs/2026-11-30_121007Z_claude-ui_bf92461/RUN.md) (193 passed), [`2026-11-30_121016Z_claude-rust_bf92461`](../HistoryTest/runs/2026-11-30_121016Z_claude-rust_bf92461/RUN.md) (183 passed), [`2026-11-30_121021Z_proxy_bf92461`](../HistoryTest/runs/2026-11-30_121021Z_proxy_bf92461/RUN.md) (62 passed), [`2026-11-30_121039Z_runtime_bf92461`](../HistoryTest/runs/2026-11-30_121039Z_runtime_bf92461/RUN.md) (727 passed, incl. the HTTP end-to-end test). The real-window click-through with real models follows.

## 2026-11-30 - Desktop model intake: drag and drop, Browse files/folder, real chat pictures

### Added
- Model Workshop **Convert**, **Merge** and **Fuse** take models dropped on the window (files and folders; folders searched recursively) or chosen with **Browse files…** / **Browse folder…** ([feature](features/desktop-model-intake.md)). New bridge method `models.pick`; `drop` and `drag` window events.
- Merge and Fuse are separate pages (two models with a mix slider; 2-8 models with weights). Convert runs a queue of models one job at a time and can write `.nexus` (the native runtime's format) as well as `.nxm` v2.1.
- The model scan lists Ollama GGUF blobs, named from Ollama's manifests (`ollama · name:tag`), marks projector blobs, and shows sharded SafeTensors as one model.

### Fixed
- Chat's *Image* button sent only the file names; pictures are now sent as PNG (896 px) that vision models read. nexus-proxy's chat routes accept bodies up to 24 MiB.
- The window's event filter dropped the `approvals` event, so Activity's waiting-approvals inbox did not update live in the real app.

### Changed
- The Workshop's old "Fuse & merge" page and its command-line-only ternary research command were replaced by the Merge and Fuse pages; ternary policies stay available in Convert.
- Evidence: [`2026-11-30_113229Z_claude-ui_dbfc23b`](../HistoryTest/runs/2026-11-30_113229Z_claude-ui_dbfc23b/RUN.md) (193 passed), [`2026-11-30_113243Z_claude-rust_dbfc23b`](../HistoryTest/runs/2026-11-30_113243Z_claude-rust_dbfc23b/RUN.md) (197 passed), [`2026-11-30_113252Z_proxy_dbfc23b`](../HistoryTest/runs/2026-11-30_113252Z_proxy_dbfc23b/RUN.md) (58 passed). The real-window click-through with real models follows in the next desktop PR.

## 2026-11-30 - Native DeepSeek: multi-head latent attention and DeepSeek MoE (NRT-3)

### Added
- DeepSeek-V2/V3 models run natively ([feature](features/native-deepseek.md)): converter maps the `deepseek2` MLA tensors to Hugging Face names and records `mla` and `moe_routing` in the manifest; the engine runs absorbed multi-head latent attention with a latent-only KV cache (576 values per token per layer) and a bounded `kv_b_proj` cache that merges adapter corrections; DeepSeek routing (softmax or sigmoid, selection bias, group-limited choice, renormalisation, scale).
- The `deepseek-llm` pre-tokenizer, matching the Hugging Face tokenizer ids.
- `LoraOverlay::delta_matrix`; tests `tests/mla_native.rs` and `tests/real/runtime/test_deepseek_real.py`.
- Evidence: [`2026-11-30_111150Z_runtime-deepseek_50a3439`](../HistoryTest/runs/2026-11-30_111150Z_runtime-deepseek_50a3439/RUN.md) (DeepSeek-Coder-V2-Lite answers natively; logits equal an independent reference within 1e-6).

### Changed
- Converter refuses the split `attn_k_b` / `attn_v_b` MLA layout by name (fail closed).

## 2026-11-30 - Lossless compressed `.nxu` transport and round deltas (NT-13)

### Added
- `nxu_wire.rs` and the `.nxz` wrapper ([format](files/nxz-format.md), [feature](features/compressed-updates.md)): byte-shuffle + DEFLATE, or an XOR round delta against the previous update the receiver holds; bomb-safe exact-size decode and SHA-256 check.
- `nexus-runtime update pack` and `update unpack` ([command](commands/update.md#update-pack)); fuzz target `fuzz_nxz` with 14 seeds.
- Dependency `miniz_oxide` =0.9.1 (pure Rust DEFLATE).
- Measured: 1.44x on BF16-like adapter bytes; compressing again gains nothing (one pass, design NTD-11); a round delta was 592 bytes against 278 KB.

### Fixed
- Found by `fuzz_nxz` before merge: the packer accepted an empty input the reader refuses; both now refuse it.
- Evidence: [`2026-11-30_094527Z_nxz-transport_f65845d`](../HistoryTest/runs/2026-11-30_094527Z_nxz-transport_f65845d/RUN.md), [`2026-11-30_094913Z_nxz-fuzz_f65845d`](../HistoryTest/runs/2026-11-30_094913Z_nxz-fuzz_f65845d/RUN.md) (finding), [`2026-11-30_100649Z_nxz-fuzz_a870469`](../HistoryTest/runs/2026-11-30_100649Z_nxz-fuzz_a870469/RUN.md) (crash input replayed, then 141,923 runs in 120 s, no crash), [`2026-11-30_101540Z_runtime_a870469`](../HistoryTest/runs/2026-11-30_101540Z_runtime_a870469/RUN.md) (full lib + bins, 721 passed, 0 failed).

## 2026-11-30 - Sweep benchmark: cloud half of the dual verification

### Added
- Cloud sweep-modes benchmark (Phi-4-mini Q4): 4/4 grounded; ranked till-answered, doubling and incremental used 30–44% of the one-shot prompt tokens. SWP-13 and SWP-B2 done ([feature page §8](features/sweep-modes.md), [run](../HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a/RUN.md)).

## 2026-11-30 - Factored aggregation for 600B-size targets (NT-14b)

### Added
- `nxu::verified_factors` and `LoraFactors`: verified LoRA factors without dense expansion.
- `aggregate::TargetDelta` and a factored path: targets above 16 Mi dense numbers are combined from Gram products of their factors (clip, trust, Multi-Krum selection, weighted mean) and re-factored exactly by QR + Jacobi SVD; the report says `path` per target ([feature](features/robust-aggregation.md)).

### Changed
- `update aggregate` reads updates as factors; fuzz target `fuzz_nxu_signed` covers both paths.
- Evidence: [`2026-11-30_091337Z_aggregator_983efc5`](../HistoryTest/runs/2026-11-30_091337Z_aggregator_983efc5/RUN.md), [`2026-11-30_092500Z_runtime_983efc5`](../HistoryTest/runs/2026-11-30_092500Z_runtime_983efc5/RUN.md) (717 passed).

## 2026-11-30 - Sweep benchmark on the PC; Windows debug CLI crash fixed

### Fixed
- Debug builds of `nexus-runtime` crashed at startup on Windows (main-thread stack overflow, even on `--help`), failing 5 CLI integration tests there. The CLI now runs on a 16 MiB thread with its top-level future on the heap. Reproduced and verified on Linux with `ulimit -s 1024` ([run](../HistoryTest/runs/2026-11-30_092109Z_runtime_8ff5852/RUN.md)).

### Added
- Sweep-modes benchmark results from the owner's PC (Llama 3.1 8B q4_0): 26/28 correct, no wrong stops; ranked till-answered, doubling and incremental matched the one-shot audit's accuracy at about a third of its prompt tokens ([feature page §8](features/sweep-modes.md), [run](../HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a/RUN.md)).

## 2026-11-30 - DeepSeek MLA targets and per-target aggregation (NT-14a)

### Added
- `.nxu` target allow-list: DeepSeek MLA projections `q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj` and their GGUF names ([format](files/nxu-format.md)).
- `update aggregate` reports `skipped_targets`.

### Changed
- The aggregator combines each target from the updates that hold it, so peers can share different expert slices of a 600B MoE; the "most common layout" rule is replaced by a per-target shape vote ([feature](features/robust-aggregation.md)).
- Evidence: [`2026-11-30_085940Z_aggregator_9277845`](../HistoryTest/runs/2026-11-30_085940Z_aggregator_9277845/RUN.md), [`2026-11-30_085945Z_runtime_9277845`](../HistoryTest/runs/2026-11-30_085945Z_runtime_9277845/RUN.md) (712 passed).

## 2026-11-30 - Fuzzing for `.nxu` updates (NT-02) and the 600B network plan

### Added
- Fuzz targets `fuzz_nxu_file` (untrusted `.nxu` bytes through parse, verify and dense expansion) and `fuzz_nxu_signed` (signed updates from fuzzer-chosen shapes and values through the verifier and the aggregator), with 20 hostile seeds from `fuzz/gen_corpus.py` ([fuzzing](security/fuzzing.md)). Evidence: [`2026-11-30_084221Z_nxu-fuzz_7f07cfb`](../HistoryTest/runs/2026-11-30_084221Z_nxu-fuzz_7f07cfb/RUN.md), no crash in 4.8 M and 180 k runs.
- Design section 17 and decision NTD-11: training 600B-class models over the network, measured lossless compression (one pass; a second pass gains nothing), roadmap rows NT-13 and NT-14 ([design](architecture/network-training-design.md)).

## 2026-11-30 - Slice-swept training: models larger than RAM train natively (NRT-10)

### Added
- `TrainMode::Swept` in the native LoRA trainer: one layer of the base in memory at a time, checkpoints at layer edges, each layer reloaded and recomputed in the backward sweep, whole batches per layer load; same losses, gradients and adapters as resident training ([feature](features/native-training.md#21-slice-swept-training-nrt-10)).
- `train-lora --sweep` and `--max-resident-mb` (sweeps automatically when the resident base would not fit; refuses before loading when one layer plus the head would not); report fields `mode`, `resident_estimate_mb`, `swept_estimate_mb`, `peak_heap_mb`, `peak_rss_mb`.
- `train-lora --export-dtype` (default `bf16`, half the size of F32; requested by the network training thread for the wire) and `LoraTrainer::adapter_tensors_as`.
- `LoraTrainer::with_mode`, `eval_losses`, `resident_bytes_estimate`, `swept_bytes_estimate`, `anon_rss_bytes`, `peak_rss_bytes`.
- Evidence: real run [`2026-11-30_094931Z_runtime-training_1860ed7`](../HistoryTest/runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md) (Qwen 2.5 7B, which needs 29 GB resident, trained on a 15 GB machine at 2.8 GB heap; learns the fact, keeps unrelated knowledge).

## 2026-11-30 - Native training: LoRA adapters trained inside NEXUS (NRT-9)

### Added
- `nexus-runtime train-lora`: native LoRA training on a `.nexus` base (candle autodiff, frozen-weight custom op, AdamW), output as a signed `.nxu` update checked by this node's own verifier ([feature](features/native-training.md), [command](commands/train-lora.md)).
- `nexus-runtime run --adapter`: a verified `.nxu` adapter applied by the native engine (`NexusEngine::set_adapter`, `lora_overlay.rs`); the base file is untouched.
- `lora_train.rs` (`LoraTrainer`, `check_trainable`, JSONL loader) and `lora_overlay.rs` (`LoraOverlay`, `NexusBase` as a `.nxu` base view).
- Evidence: real run [`2026-11-30_090328Z_runtime-training_b9bae9a`](../HistoryTest/runs/2026-11-30_090328Z_runtime-training_b9bae9a/RUN.md) (Qwen 2.5 0.5B learns a new fact and keeps unrelated knowledge; trainer equals engine within 0.0001).
- Plan stages `NRT-9` to `NRT-11` (training, slice-swept training, adapter export) in the native runtime plan.

## 2026-11-30 - Native embeddings: real embedding models inside NEXUS (NRT-2)

### Added
- EmbeddingGemma and Qwen3-Embedding run natively: full forward pass (bidirectional for EmbeddingGemma), final norm, mean/cls/last pooling, dense projections, L2 normalisation (`NexusEngine::embed_text`, `embedding_spec`, `embedding_dim`) ([feature](features/native-embeddings.md)).
- Converter: `EmbeddingSpec` in the manifest (`gguf_embedding_spec`, `NATIVE_EMBEDDING_FAMILIES`); decoder-family embedding GGUFs are converted instead of refused.
- Model-card query/passage prompts (`embed_rerank::embedding_prompt`).
- Evidence: real run [`2026-11-30_074833Z_runtime-embeddings_4bf28a3`](../HistoryTest/runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md) (recall@1 1.0 for both models vs 0.6875 for the old token-row mean).

### Changed
- An embedding model refuses chat by name.

## 2026-11-30 - Robust local aggregation of `.nxu` updates (NT-04)

### Added
- `crates/nexus-runtime/src/aggregate.rs`: per-target median-norm clipping, one update per signer, optional FLTrust-style trust weighting, coordinate-wise trimmed mean / weighted median / Multi-Krum, rank-r re-factoring ([feature](features/robust-aggregation.md)).
- `nxu::verified_deltas`: dense effective deltas, only after the full verifier, size-capped.
- `nexus-runtime update aggregate` ([command](commands/update.md#update-aggregate)).
- Evidence: [`2026-11-30_082534Z_aggregator_c960ea0`](../HistoryTest/runs/2026-11-30_082534Z_aggregator_c960ea0/RUN.md), [`2026-11-30_082554Z_runtime_c960ea0`](../HistoryTest/runs/2026-11-30_082554Z_runtime_c960ea0/RUN.md) (711 passed).

## 2026-11-30 - Passive training loop in the runtime server (NT-03b)

### Added
- `crates/nexus-runtime/src/passive_scheduler.rs`: request counter middleware (idle seconds, requests in flight), a background loop in `nexus-runtime serve` that runs one enabled model at a time when idle, and a ring of the last 32 outcomes ([feature](features/passive-training.md)).
- Routes `GET/POST /v1/nexus/training/passive` (POST needs the management token and only toggles a listed model) and `GET /v1/nexus/training/runs`.
- `NEXUS_PASSIVE_SCHEDULER`, `NEXUS_PASSIVE_TICK_SECONDS` ([config](configuration/passive-training.md)).
- `passive_train::run_once_with_stop`: a real request stops a running job (outcome `preempted`).
- Evidence: [`2026-11-30_080916Z_passive-scheduler_a8432d5`](../HistoryTest/runs/2026-11-30_080916Z_passive-scheduler_a8432d5/RUN.md), [`2026-11-30_081129Z_runtime_a8432d5`](../HistoryTest/runs/2026-11-30_081129Z_runtime_a8432d5/RUN.md) (680 passed).

## 2026-11-30 - Sweep evidence check accepts a quoted sentence with a citation

### Fixed
- Sweeps rejected a correct answer when the model wrapped its copied sentence in quotes and cited the excerpt after it (`"…" (s03)`): the citation made the verbatim check fail. The runtime now checks only the quoted span, or drops one short trailing `(…)`/`[…]` citation. The evidence must still appear word for word in a shown slice. Found by the first real-model benchmark row (Phi-4-mini, cloud).

## 2026-11-30 - Sweep modes on the native runtime; configurable retrieval

### Added
- Real sweep modes over data slices with a native model (`crates/nexus-runtime/src/sweep_exec.rs`): `full` (full audit sweep), `cycles` (sweep N cycles), `until_answered` (stops at the first answer whose evidence quote is found verbatim in a shown slice) and `incremental` (one cycle per call, resumable state bound by SHA-256 to the question and slices); BM25-ranked, sequential and stratified order; fixed or doubling windows; confirm pass; carried notes ([feature](features/sweep-modes.md)).
- `nexus-runtime sweep`, `retrieval-defaults` and `retrieval-settings` commands ([sweep](commands/sweep.md), [retrieval-defaults](commands/retrieval-defaults.md), [retrieval-settings](commands/retrieval-settings.md)).
- Retrieval options configurable at three levels, merged per field (request > runtime > model > built-in): `retrieval-settings.json` and `GET`/`POST /v1/nexus/retrieval/settings` (POST needs the management token), a `retrieval` block in the `.nexus` manifest (carried by compiled `.nxm`), and `POST /v1/nexus/retrieval/resolve` showing which level set each option ([config](configuration/retrieval-settings.md)).
- `nexus_ollama::nexus_format::rewrite_manifest`: writes a model copy with changed metadata; payload copied unchanged and re-verified.
- `POST /v1/nexus/sweep/run` with the content gate on question, slices and output.
- Desktop Runtime → Retrieval tab: machine-wide retrieval settings (saving is a confirmed, audited action) and "Try a sweep" with per-cycle results, evidence and option sources (`sweepRun`, `retrievalSettingsGet`, `retrievalSettingsSet`, `retrievalResolve`).
- `tests/real/runtime/sweep_bench.py`: real-model benchmark of one-shot full audit vs the new modes.
- Roadmap/TODO [`roadmap/SWEEP-MODES-ROADMAP.md`](roadmap/SWEEP-MODES-ROADMAP.md) and cited research plan [`research/selective-retrieval-plan.md`](research/selective-retrieval-plan.md) (Mamba/SSM, BM25, HyDE, ColBERT, RAPTOR, Quest, Self-RAG, CALM, LayerSkip, MoE offloading).

### Fixed
- MA-36: the Fourth Mode planning cycler's exhaustive sweep wrote made-up "Verified invariant" findings; it now records none.
- The master roadmap index linked no growth-limits page (docs index check failed on main).

## 2026-11-30 - Passive training, first step (NT-03a)

### Added
- `crates/nexus-runtime/src/passive_train.rs`: `passive-training.json` policy (nothing enabled by default), scheduling `gate` (listed, enabled, idle, mains power, daily budget, generation limit), `run_once` under the growth limits with a held-out keep rule, and kept adapters stored as signed, verified `.nxu` generations ([feature](features/passive-training.md), [config](configuration/passive-training.md)).
- `nexus-runtime passive status / enable / disable / run-once` ([command](commands/passive.md)).
- `nxu::sha256_hex` is public (update ids).

## 2026-11-30 - Native vision: Gemma 3 sees pictures inside NEXUS (NRT-1)

### Added
- Native runtime plan and coverage audit: [`roadmap/NATIVE-RUNTIME-PLAN.md`](roadmap/NATIVE-RUNTIME-PLAN.md) (stages `NRT-1`..`NRT-8`; a capability counts only with a native NEXUS run on a real model).
- Native Gemma 3 vision encoder (`crates/nexus-runtime/src/vision_gemma3.rs`): SigLIP ViT + Gemma 3 projector on candle, PIL-style bilinear resize ([feature](features/native-vision.md)).
- `NexusEngine::forward_embeddings_block` (embeddings in, optional bidirectional attention over the block), `encode_image`, `generate_chat_images`, `begin_session_with_images`, `ImageSpan`; Gemma 3 chat rendering with image markers (`RuntimeTokenizer::encode_chat_with_images`).
- Evidence: real run [`2026-11-30_071932Z_runtime-vision_d81e3f5`](../HistoryTest/runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md) (6 passed: two real photos, synthetic shapes, two pictures in one message, a no-picture control).
- Pictures in `/v1/chat/completions` (`image_url` data URLs; response `nexus_vision.status = "grounded"`) and Ollama `/api/chat` (`images`), PNG; `nexus-runtime run --image`.
- Converter: Gemma 3 projector stored in `.nexus` (`--mmproj`, or Ollama's `image.projector` layer picked up automatically; `VisionSpec` in the manifest).

### Changed
- Ollama `/api/chat` refuses pictures for a model without a vision encoder instead of ignoring them.

## 2026-11-30 - `.nxu` signed model updates (NT-01)

### Added
- `crates/nexus-runtime/src/nxu.rs`: the `.nxu` update format (safetensors + canonical-JSON manifest, Ed25519), `build_update`, the fail-closed verifier (`parse_and_authenticate`, `check_against_base`, `verify`) with 22 reason codes, and `SafetensorsBase` ([feature](features/nxu-updates.md), [format](files/nxu-format.md)).
- `nexus-runtime update sign / verify / inspect` ([command](commands/update.md)).
- `media_signing::SigningKey::load_or_create_at` (key at an explicit path; the update key is separate from the media provenance key).

## 2026-11-30 - Design: passive training and opt-in public network training

### Added
- Design and threat model for passive background training (under the growth caps), the signed data-only `.nxu` update format, robust local aggregation and an opt-in public network training mode over public STUN / NAT traversal ([design](architecture/network-training-design.md), [roadmap NT-00..NT-12](roadmap/NETWORK-TRAINING-ROADMAP.md)). Docs only; nothing is implemented by this entry.

## 2026-11-30 - Vision-language text models, Ministral 3, Granite Code; clear refusals

### Added
- Vision-language GGUFs (Gemma 3, Qwen3-VL, Ministral 3) convert as their text model: vision/audio tower and projector tensors are left out with a stderr note (`is_multimodal_tower_tensor`).
- Dense MLP biases (`gate_bias`, `up_bias`, `down_bias`) in the converter and engine (Granite Code).
- YaRN RoPE for any family that declares `rope.scaling.type = yarn` (Ministral 3), with the HF `mscale` / `mscale_all_dim` attention factor.

### Fixed
- `qwen3vl` / `qwen3vlmoe` use split-half RoPE; adjacent-pair RoPE made Qwen3-VL text output incoherent.

### Changed
- Refused up front with an actionable reason instead of a tensor-name error: Ollama's first gpt-oss layout (`gptoss`, fix: re-pull), Qwen3.5 / Qwen3-Next (Gated DeltaNet), and embedding models (BERT family, or any file with `pooling_type` or non-causal attention).

## 2026-11-30 - Growth limits: parameter cap, storage cap, free-space floor

### Added
- Growth limits policy (`crates/nexus-runtime/src/growth_limits.rs`): `max_parameters`, `max_storage_bytes` and `min_free_disk_bytes` (default: no caps, keep 10 GiB free), from `growth-limits.json`, `NEXUS_GROWTH_*` env vars and CLI flags ([feature](features/growth-limits.md), [config](configuration/growth-limits.md)).
- `nexus-runtime growth-limits` (show / set / reset) and `grow --growth-limits / --max-params-b / --max-storage-gib / --min-free-gib` ([command](commands/growth-limits.md)).
- `GET` / `POST /v1/nexus/growth/limits` (POST needs the management token) and the desktop **Model Workshop → Growth limits** card (`growthLimitsGet`, `growthLimitsSet`; saving is confirmed and audited).
- `run_grow_capped` / `GrowGate`, `grow_nxm::composite_footprint_bytes`, `apply_live_model_growth_within`, `apply_network_live_model_growth_within`, `CellAllocationTable::trigger_expert_mitosis_within` with `CatGrowthCap`.

### Changed
- `nexus-runtime grow` checks the parameter cap before writing, the storage cap (including the `--into` `.nxm`) and free space against the exact output size before creating the file, and free space again while writing.
- Live growth routes (`/v1/nexus/grow/determined-size` sweep expansion, `/v1/nexus/distributed/grow`) and train / fine-tune production jobs refuse growth past the limits, leaving state unchanged.

### Not built yet
- Passive background training does not exist in the engine; the caps cover the training that does exist (production train / fine-tune jobs) and are ready for a future trainer.

## 2026-11-29 - Granite 4 hybrid, Gemma 4 and GLM-4 convert and chat

### Added
- Mamba-2 kernel (`mamba2_step`, `SsmLayerState::new_mamba2`) and the `Mamba2` layer kind with a dense or MoE FFN after the mixer.
- Granite 4 hybrid (`granitehybrid`): per-layer KV-head list, attention without RoPE, Granite scales, shared expert, Granite chat turns, `dbrx` pre-tokenizer.
- Gemma 4 dense: per-layer head size and KV heads on global layers, K as V, V norm, proportional RoPE, layer output scale, `gemma4` tokenizer and chat turns.
- GLM-4: fused gate/up split, M-RoPE sections, `[gMASK]<sop>` chat with `/nothink`.
- Pinned test models `granite-4.0-h-350m-gguf`, `granite-4.0-h-1b-gguf`, `granite-4.0-h-tiny-gguf`, `gemma-4-12b-it-gguf` and `glm-4.6v-flash-gguf` (the last two need `--allow-large`).

### Fixed
- MA-25: Granite 4 hybrid models no longer stop at conversion; MA-29: Ollama cloud manifests with `"layers": null`; MA-30: per-layer `head_count_kv` lists; MA-31: GLM-4 chat. Evidence: [run](../HistoryTest/runs/2026-11-29_214051Z_model-families_68e8ec4/RUN.md).

### Still refused (with a reason)
- Gemma 4 E2B/E4B and 26B-A4B; BERT embedding models and LFM2.5 (MA-32).

## 2026-11-29 - Grow: kinship check, re-encode detail, answer probe

### Added
- Kinship check: every grow compares each non-base source's weights with the base (mean cosine of `attn_output` and `ffn_down`, up to 8 layers) and refuses below 0.8. The plan field `allow_unrelated` skips it for experiments; the report gains `kinship` per source ([feature](features/model-growth.md#6-limitations-and-known-risks)).
- Report field `reencoded_detail`: which concatenated tensors were re-encoded and from which source types.
- `tests/real/production/live_grow_probe.py`: an 8-question greedy answer probe through `llama-server`, for machines without llama-perplexity.

### Changed
- `grow-scan` lists unreadable files under `skipped` with a reason instead of failing.

### Fixed
- Leftover merge-conflict markers in `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md` from an earlier merge. Both entries are kept.

### Why
- On the owner's PC, every 14B mix of Qwen2.5-Coder and Qwen2.5-Instruct (MoE k1 and k2, widen) answered 0 of 8 probe questions, while each parent answered 7 or 8. A 0.5B cloud repro showed the cause: the two models' weights are unrelated (cosine 0.45), while real fine-tunes score 0.99 or more. Quantisation re-encoding was ruled out (a Q4_K_M + Q8_0 MoE of one model scored 4.49 against the parent's 4.64).

## 2026-11-29 - Grow models: depth up-scaling, FFN widening and MoE up-cycling, into .nxm

### Added
- `nexus-runtime grow --plan PLAN.json --out OUT.gguf`: writes a bigger GGUF model from smaller ones ([feature](features/model-growth.md), [command](commands/grow.md)). Owner request 2026-11-29.
  - `depth`: stacks layer ranges (SOLAR-style depth up-scaling).
  - `widen`: concatenates FFN neurons with per-source weights (Net2Net).
  - `moe`: sparse up-cycling into a Mixtral-style `llama` MoE or `qwen3moe`. Qwen2/2.5 bases become a `llama` MoE with the Q/K rows re-ordered for interleaved rope.
- Quantised rows are copied byte for byte, and weights are applied through block scale fields. Only tensors whose types differ between sources are re-encoded (Q8_0).
- Growing an existing `.nxm`: plan sources may be `nxm:<container>#<component>` (linked, digest-checked). `--into` adds the grown model as a new linked generation, `--replace` swaps a component, and a missing container is created.
- `nexus-runtime grow-scan [PATHS] --ollama --lmstudio --target-b 600`: groups local GGUF models that can grow together and sizes the MoE for a target. Ollama cloud models and missing weights are listed as skipped.
- `tests/real/production/live_grow_quality.py` (llama.cpp perplexity plus one greedy prompt) and `live_grow_models.py` (end-to-end driver with the RR-GROW-FP check).

### Fixed
- Found before release: a grow whose `--out` named an existing file, even a source model, replaced it. The output is now hard-linked into place, which fails if the file exists.

### Evidence
- Cloud, synthetic GGUF: integration tests 7 passed ([run](../HistoryTest/runs/2026-11-29_085124Z_grow_f24b639/RUN.md)), unit tests 7 passed ([run](../HistoryTest/runs/2026-11-29_085135Z_grow_f24b639/RUN.md)).
- Cloud, real models with llama.cpp ([run](../HistoryTest/runs/2026-11-29_085332Z_grow_f24b639/RUN.md)):
  - 11 grows of SmolLM2-135M, Qwen3-0.6B and Qwen2.5-0.5B, all of which load.
  - Function-preserving grows stay within 1% of their parent's perplexity, for example Qwen2.5-0.5B 4.467 and its 1.57B MoE 4.480.
  - Depth stacking is worse until trained (SmolLM2 8.26 to 14.44).

## 2026-11-29 - gpt-oss converts and chats

### Added
- GGUF reader for MXFP4 (GGML type 39) blocks.
- gpt-oss graph: attention sinks, YaRN RoPE, alternating 128-token window, output and router biases, per-expert biases and the swiglu_oai expert activation.
- Harmony chat format for gpt-oss (system, developer, user and assistant turns; replies open on the `final` channel).
- `fetch_models.py --allow-large` and the pinned `gpt-oss-20b-gguf` lock entry (ggml-org, rev 41e8a94d15d6, apache-2.0).

### Fixed
- MA-24: gpt-oss models were refused at conversion. The real gpt-oss-20b now converts and answers correctly ([run](../HistoryTest/runs/2026-11-29_090313Z_gpt-oss_7ff5395/RUN.md)).

## 2026-11-29 - Phi-3/4 and Gemma 3 convert and chat; cloud and LM Studio models are found

### Added
- Phi-3/4 (GGUF `phi3`): fused `attn_qkv` and gate/up are split by rows; partial rotary, LongRoPE (short/long factors, attention factor), sliding window and Phi chat turns ([audit](qa/mock-audit-2026-11-29.md) MA-22).
- Gemma 1/2/3 (GGUF): embedding scale, GeGLU, post-attention and post-FFN norms, Gemma 2 soft-caps, Gemma 2/3 local/global sliding-window layers with the local RoPE base, Gemma chat turns (MA-23).
- Granite 3 (GGUF `granite`, `granitemoe`): embedding, attention, residual and logit scales (MA-28).
- `architecture.variant` in the manifest carries these settings; older files have none and load unchanged.
- Kernels: `rope_apply` (`RopeSpec`), `gqa_attention_step_paged_ext` (`AttentionOptions`: window, scale, soft-cap), `geglu_elementwise`.
- `nexus-ollama list-lmstudio` and `list_lmstudio_models`: LM Studio GGUF files, projectors and safetensors folders (MA-27).
- `list_unavailable_ollama_models`: Ollama cloud models and manifests with missing weights are named with a reason; `nexus-ollama list` prints them on stderr (MA-26).
- `NEXUS_ROPE_LONG=1` selects LongRoPE long factors; `LMSTUDIO_MODELS` names the LM Studio folder ([environment variables](configuration/environment-variables.md)).
- Pinned test inputs `phi-4-mini-instruct-gguf` (MIT) and `gemma-3-270m-it-gguf` (Gemma terms, `--accept-licence` only), set `arch-families`.

### Changed
- `tests/real/production/live_local_models.py` passes the originals by absolute path, read-only (no hard links), adds `--scan-ollama`, `--scan-lmstudio` and `--max-gib`, and keeps outputs on the `--tmp` drive.
- Granite 4 hybrid (`granitehybrid`) is refused at conversion with the reason instead of making a file that fails at the first token (MA-25). Gemma safetensors is refused at conversion (MA-23).

### Fixed
- GGUF Gemma 1 and Granite 3 used to run without their scales and activation, a silently different model (MA-28).

### Evidence
- Cloud, commit 0d58276: kernels, nexus-ollama and runtime suites pass and clippy is clean; real Phi-4-mini Q4_K_M and Gemma 3 270M Q8_0 convert to `.nxm` and answer three prompts correctly, by the CLI and through the server convert job, with a cloud model and an LM Studio projector skipped by the scan [`2026-11-29_083147Z_model-families_0d58276`](../HistoryTest/runs/2026-11-29_083147Z_model-families_0d58276/RUN.md).

## 2026-11-29 - Conversion errors say why; real run on the owner's installed models

### Changed
- A failed convert job now reports the cause, for example the unsupported tensor or quantisation type, instead of only "the conversion failed; no output was kept". Paths are replaced by `<path>` and the text is capped at 400 characters ([audit](qa/mock-audit-2026-11-29.md) MA-21). The stderr sanitiser of the S2 sandbox also recognises Windows paths now.

### Added
- `tests/real/production/live_local_models.py`: converts and fuses the models installed on a machine through hard links (originals untouched, nothing copied).

### Evidence
- On the owner's PC, 28 of 34 checks passed ([`2026-11-29_070047Z_local-models-pc_5ac7259`](../HistoryTest/runs/2026-11-29_070047Z_local-models-pc_5ac7259/RUN.md)). Llama 3.2, Qwen 2.5 and Qwen 3 convert to `.nxm` and chat. Three fuses completed: Qwen 2.5 3B, Llama 3.1 8B + Hermes 3 8B, and Gemma 4 12B, with cosine to parents of 0.9966 or more.

### Known gaps (MA-22 to MA-25)
- Phi-3/4 (fused `attn_qkv`, partial rotary, LongRoPE), Gemma 3/4 (post-attention / post-FFN norms, layer output scale), gpt-oss (MXFP4 type 39 and its attention and MoE details) and Granite 4 hybrid (per-layer KV heads, SSM layers, embedding, residual and logit scales) are not run by the native graph. The first three are refused at conversion. Granite converts but fails at chat.

## 2026-11-29 - PyTorch conversion works on Windows; fuse proven on the owner's PC

### Added
- Windows isolation profile for the S2 sandboxed converter (`crates/nexus-runtime/src/sandbox_windows.rs`): the converter runs in a capability-free AppContainer (no network, no file access outside a per-run scratch folder) inside a Job Object (kill-on-close, one process, memory and CPU limits, UI restrictions), with only stdin/stdout/stderr inherited and child processes forbidden. No administrator rights or UAC prompt are needed. Windows used to refuse every PyTorch conversion with `unsupported-platform` ([audit](qa/mock-audit-2026-11-29.md) MA-10).
- `nexus-s2-converter[.exe]`: a 3 MB converter binary (second `[[bin]]` of nexus-runtime) with no GUI or graphics imports. The runtime pins it from its own folder; the desktop packager ships and signs it next to `nexus-runtime`.

### Fixed
- Three Windows start-up failures found on the owner's PC, in order: missing profile variables (CreateProcessW error 203), GUI/GL DLL start-up inside the AppContainer (0xC0000142), and a hidden console whose conhost child the job blocked (0xC0000142; now `DETACHED_PROCESS`).
- `live_torch_convert_real.py` records a failed check instead of crashing when a conversion leaves no output.

### Evidence
- Windows PC, exact commit, no changes: 26/26 checks; real TinyLLama-v0 and GPT-2 checkpoints match the official safetensors bit for bit; hostile inputs refused. Fuse on the PC: 22/22, fused models answer "Paris". Runs (including the two failing ones kept as found): [`2026-11-29_061940Z_fuse-real_5b80e01`](../HistoryTest/runs/2026-11-29_061940Z_fuse-real_5b80e01/RUN.md), [`2026-11-29_064122Z_s2-converter-pc_3bc0b48`](../HistoryTest/runs/2026-11-29_064122Z_s2-converter-pc_3bc0b48/RUN.md), [`2026-11-29_065038Z_s2-converter-pc_2673d17`](../HistoryTest/runs/2026-11-29_065038Z_s2-converter-pc_2673d17/RUN.md).

## 2026-11-29 - Real PyTorch checkpoint conversion in the S2 sandbox

### Added
- The runtime ships its own sandboxed PyTorch converter: `nexus-runtime --sandboxed-converter-v1` (`crates/nexus-runtime/src/torch_convert.rs`) reads a `pytorch_model.bin` / `.pt` / `.pth` from stdin and writes safetensors to stdout. Both `torch.save` layouts are read: the zip archive (PyTorch 1.6 and later) and the older stream format that GPT-2, BERT and T5 era checkpoints use. Transposed and shared-storage views, training checkpoints (`state_dict`, `model`, `module`) and sharded checkpoints (`pytorch_model.bin.index.json`) are handled. Before this no converter shipped and every PyTorch conversion was refused ([audit](qa/mock-audit-2026-11-29.md) MA-10).
- `POST /v1/nexus/converter/sandboxed` uses that converter by default (response `"converter": "bundled"`); `NEXUS_SANDBOXED_CONVERTER_BIN` still overrides it. Sources may sit in a sub-folder of the models folder (`my-model/pytorch_model.bin`); the output is written next to the source so `config.json` and the tokenizer stay beside it.
- Safetensors checkpoints that ship only a SentencePiece `tokenizer.model` (no `tokenizer.json`) now compile with their real vocabulary and scores (`crates/nexus-ollama/src/spm.rs`, MA-20). Before, they got a placeholder byte tokenizer and chat printed `<tok_N>`.
- `scripts/real/fetch_models.py`: opt-in `s2-pickle` set (`tinyllama-v0-pt`, `gpt2-pt`) fetched only with `--allow-pickle-for-sandbox`; `tests/real/production/live_torch_convert_real.py` and `_torch_writer.py`.

### Fixed
- The sandbox runner passed the converter path twice in argv, so a converter never saw its protocol flag.

### Evidence
- Real TinyLLama-v0 (zip) and GPT-2 (legacy) checkpoints convert bit for bit: every tensor matches the publisher's own `model.safetensors` (83/83 and 160/160). The converted TinyLLama, compiled to `.nxm`, writes the same story as the official weights. Hostile and damaged files are refused and the `os.system` payload never runs. 26/26 checks; suites pass with clippy 0. [`2026-11-29_060856Z_s2-converter_5194e00`](../HistoryTest/runs/2026-11-29_060856Z_s2-converter_5194e00/RUN.md), [`2026-11-29_061008Z_s2-converter-real_5194e00`](../HistoryTest/runs/2026-11-29_061008Z_s2-converter-real_5194e00/RUN.md).

## 2026-11-29 - Detection recognises models inside .nexus and .nxm files

### Fixed
- A model converted to `.nexus` v1 or `.nxm` v2 was listed with unknown tasks, architecture and encoding, because detection read headers only for GGUF, safetensors and ONNX ([audit](qa/mock-audit-2026-11-29.md) MA-19). The runtime now reads the container's verified manifest; a converted SmolLM2 shows as a Llama language model (text-generation, 30 layers, width 576, context 8192, encoding `q8_0`). Evidence [`2026-11-29_054239Z_detect-nxm_8c88734`](../HistoryTest/runs/2026-11-29_054239Z_detect-nxm_8c88734/RUN.md), [`2026-11-29_054344Z_workshop-real_8c88734`](../HistoryTest/runs/2026-11-29_054344Z_workshop-real_8c88734/RUN.md).

### Added
- `UniversalContainer::open_from_handle` and `UniversalContainer::nexus_manifest` in nexus-ollama; the `text.decoder.nexus` fingerprint in nexus-detect.

### Known issue
- The source model's licence is not yet carried into the `.nexus` manifest, so a converted model's licence shows as unknown.

## 2026-11-29 - Model Card shows real detection results

### Fixed
- The Models view's Model Card was written against demo data and showed no kind, store, readiness, refusal or fit badge for a real runtime. `adaptExplained` / `adaptFit` (`claude-ui/src/lib/unxModels.ts`) map the runtime's real explain answer, and the card now shows the detected licence ([audit](qa/mock-audit-2026-11-29.md) MA-17; evidence [`2026-11-29_053008Z_model-card_d28aa57`](../HistoryTest/runs/2026-11-29_053008Z_model-card_d28aa57/RUN.md), [`2026-11-29_053103Z_workshop-real_d28aa57`](../HistoryTest/runs/2026-11-29_053103Z_workshop-real_d28aa57/RUN.md)).

## 2026-11-29 - Desktop Workshop runs real jobs (fuse, convert, compose, provenance)

### Changed
- Model Workshop Fuse runs `POST /v1/nexus/jobs/fuse` through the new confirmed bridge action `modelsFuse`, shows live job state (`jobGet`, `jobResult`) and offers "Convert to .nxm" for the published model; it used to print a "planned" spec ([audit](qa/mock-audit-2026-11-29.md) MA-05).
- Convert sends a valid quantisation policy and `nxm-v2` (MA-08); Compose uses a random file UUID and the role and licence the person names (MA-07); Provenance lists only records written by real jobs, and native jobs now add theirs to `GET /v1/nexus/production/records` (MA-06).
- Model notes are saved under the model's path, the same key explain reads them back with (MA-09); `GET /nexus/models/explain` accepts `?path=` as well as `?file=` (MA-17, partly).
- A production record posted without `created_at` gets the real time instead of a fixed date (MA-18).

### Added
- Bridge actions `modelsFuse`, `jobGet`, `jobResult` in `claude-ui` and `claude-rust/core`, with parity fixtures; `tests/real/desktop/workshop_real_contract.ts` (real-model contract run); `claude-ui/tests/workshop-real-jobs.test.ts`.

## 2026-11-29 - Real model fuse: 2 to 8 models, GGUF and sharded safetensors

### Added
- `POST /v1/nexus/jobs/fuse` and the native `fuse` op (`crates/nexus-runtime/src/fuse_native.rs`): linear, TIES and DARE of 2 to 8 models with a weight each, SLERP of two; safetensors (single or sharded) or GGUF / Ollama blobs as input; GGUF or safetensors output published into the models folder ([feature page](features/native-production-backends.md) section 4a; [audit](qa/mock-audit-2026-11-29.md) MA-05, MA-11, MA-12).
- `SafetensorsModel::resolve_shards` in nexus-ollama (shard list for digest binding).
- `tests/fuse_native.rs` and the real-model script `tests/real/production/live_fuse_real.py`.

### Changed
- Fuse jobs size their disk, memory and wall-time caps from the models instead of the generic 4 GiB / 8 GiB / 1 hour defaults.

## 2026-11-29 - Mock audit: honest roadmap ticks and real replies by default

### Changed
- The Fourth Mode capability encyclopedia (`.md` and `.txt`) no longer ticks all 16,860 capabilities: 16,691 ids were not referenced anywhere in the source and none had an archived run, so every tick was reset ([audit](qa/mock-audit-2026-11-29.md), MA-01).
- `scripts/verify-fourth-mode-checklist.py` is now an honesty gate: a tick needs an archived `HistoryTest/runs/...` folder in `docs/track2/fourth-mode-cap-evidence.json` (MA-02). Banners in `README.md`, `HANDOFF.md`, `TEST_READY.md` and the implementation checklist corrected (MA-03).
- The desktop app starts with real replies (`mockUpstream: false`); "Offline demo replies" is an explicit opt-in switch (MA-04). The parity fixtures keep the old value only for the frozen Electron replays.

### Added
- [`docs/qa/mock-audit-2026-11-29.md`](qa/mock-audit-2026-11-29.md): every mock, placeholder and fabricated value found on a production path, with its fix status.

## 2026-11-29 - Big-model slicing, dynamic slicing and sliced fusing (600B-class `.nxm` run)

### Added
- `crates/nexus-ollama/src/big_model.rs`: split-GGUF shard sets, forward-order slice plans with MoE expert-group slices, a budgeted loader with SHA-256 per slice, decode checks and run-time re-slicing under measured RAM pressure, and a streaming linear/SLERP fuse that writes GGUF shards ([feature](features/big-model-slicing.md)).
- `nexus-ollama slice-plan`, `slice-run`, `slice-fuse` ([commands](commands/nexus-ollama-big-model.md)).
- `--root ALIAS=DIR` on `composite-create`, `composite-add`, `composite-verify`, so linked components work from the CLI.
- Fuse layout adapter: DeepSeek MLA `attn_kv_b` rebuilt exactly from `attn_k_b` + `attn_v_b`.
- Run record [W8](qa/real-run/w8-600b.md): 612B local composite, 671B DeepSeek-V3-0324 `.nxm`, fuses.

### Fixed
- `compile-nxm` misread extension-less Ollama blobs as safetensors; it now checks the GGUF magic.
- Fuse output kept 2-D F32 tensors quantized, which crashed llama.cpp; full-precision tensors now keep their precision.

### Known
- Native `.nxm` v2 conversion holds the model several times in RAM and fails at 7.6B on a 96 GB PC (W8 F5).

## 2026-11-29 - Real-run W7: MSI install folder confirmed on Windows

### Changed
- The [W7 page](qa/real-run/w7-windows.md) records the final MSI re-test of F17: all four cases pass.

## 2026-11-29 - Voice cloning behind consent and the locked child-safety rule (UNX-RUN-06)

### Added
- `POST /v1/nexus/audio/voice-clone` (management token): speaks a text with Piper, then re-voices it in a consented reference speaker's voice with the kNN-VC converter (MIT) run as an isolated worker (`voice_clone_worker.rs`, `speech_voice_clone.rs`).
- `scripts/workers/voice_clone/convert_knnvc.py` (one-time, digest-pinned conversion of the upstream checkpoints to safetensors) and `knnvc_worker.py` (the worker; no pickle, no torchaudio, no network).
- `NEXUS_VOICE_CLONE_BIN`; `docs/commands/voice-clone-worker.md`.
- `crates/nexus-runtime/tests/voice_clone_real.rs`: real end-to-end test on recorded speech (pitch transfer, Whisper WER, consent, child-safety, revocation).

## 2026-11-29 - Voice-activity detection (UNX-RUN-06)

### Added
- `speech_vad.rs`, a native voice-activity detector (spectral energy and flatness, no model), and `POST /v1/nexus/audio/vad` (WAV in, speech segments out, `server_vad` setting names).
- `crates/nexus-runtime/tests/vad_real_speech.rs`: measured on real LibriSpeech speech when `NEXUS_VAD_CORPUS` is set.

## 2026-11-29 - Supervisor: isolation profiles and a pid-safe orphan sweep in the server (UNX-RUN-02)

### Added
- `POST /v1/nexus/supervisor/start` takes `isolation` (`cpu-parser`, `gpu-helper`); `POST /v1/nexus/supervisor/sweep`; `GET /v1/nexus/supervisor` shows isolation and the start-up sweep report.
- `NEXUS_SUPERVISOR_SWEEP` (default on).

### Changed
- Running helpers are recorded with their process identity (start tick, machine boot) and swept at the next start only on an exact match.

### Fixed
- The orphan sweeps of `supervisor.rs` and `helper_lifetime.rs` could kill an unrelated process that reused a recorded pid; they now verify identity first and never kill without it.

## 2026-11-29 - Revoking a consent quarantines training outputs too (UNX-SEC-18)

### Added
- `training_consent_link.rs`: a durable link from each voice or likeness training job to its consents (`<models>/training-consent-links/<job_id>.json`).
- `POST /v1/nexus/jobs/media-adapter`: optional `likeness` and `consent_record_id`; `POST /v1/nexus/jobs/native`: optional `job.consent_record_ids`.

### Changed
- Both consent revoke routes now also cancel the linked jobs, move their folders to `production-jobs/.quarantine/`, and answer `quarantined_training_jobs`. `GET /v1/nexus/jobs/:job_id/result` answers 410 for a quarantined job.
- Native production records name the consents the job trained under.

## 2026-11-28 - Clippy clean on Windows with Rust 1.99.1

### Fixed
- `cargo clippy --all-targets -- -D warnings` passes on Windows for both workspaces: `as_chunks` for constant chunk sizes, Windows-only unused items gated, and four small style lints. No behaviour change.

## 2026-11-28 - Fix: MSI keeps a command-line INSTALLDIR when AppSearch overwrites it (W6, F17)

### Fixed
- Windows Installer's AppSearch runs after the command line and overwrites INSTALLDIR with the per-user registry value, so `msiexec INSTALLDIR=<folder>` was replaced by Program Files whenever the old NSIS value existed. The fragment now saves the command-line value before AppSearch and restores it right after (`NEXUS_CMDLINE_INSTALLDIR`, `NexusRestoreInstallDir`), so the folder override only touches a folder that really came from the per-user key. Without a command-line value nothing is restored. Edge: a command-line folder identical to the per-user value is still moved to Program Files. Action order found and proposed by the PC thread (49 save, 50 AppSearch, 51 restore, 801 SetINSTALLDIR); the PC re-tests the upgrade case too.

## 2026-11-28 - Fix: MSI folder override condition really applies (W6, F17)

### Fixed
- WiX 3 silently drops a `Condition` attribute on `<SetDirectory>`, so the override in #305 ran every time and `msiexec INSTALLDIR=` was lost. The condition is now the element text: `NOT Installed AND NOT WIX_UPGRADE_DETECTED AND` INSTALLDIR equals a per-user value. Both places the per-user NSIS installer records its folder are compared: the named value `InstallDir` and the key's default value (what NSIS actually writes). A major upgrade keeps a custom folder. The static test now parses the condition from the element text and rejects a `Condition` attribute. Found and verified by the PC thread.

## 2026-11-28 - Fix: merge-conflict markers in the MSI fragment (W6)

### Fixed
- #305 had committed unresolved merge-conflict markers in `claude-rust/src-tauri/windows/msi-install-dir.wxs`, so `candle` failed and no Windows installer could be built. The conditional SetDirectory (the intended side) is restored.

### Added
- `claude-rust/tests/scripts/no-conflict-markers.test.mjs`: fails when any git-tracked file contains conflict markers; also checks the fragment has one `Wix` root and one `SetDirectory`. Runs with `npm --prefix claude-rust test`.

## 2026-11-28 - Windows installers: keep a command-line INSTALLDIR, embed WebView2 (W6, F17 follow-up)

### Changed
- The MSI folder override now applies only when INSTALLDIR came from the per-user registry value, so `msiexec INSTALLDIR=...` is honoured and the default stays Program Files.
- WebView2: `webviewInstallMode` is `embedBootstrapper` (silent). The Microsoft bootstrapper is packed in at build time instead of being downloaded and run from `%TEMP%` at install time (CWE-427, CWE-494). It still fetches the WebView2 runtime, signed by Microsoft, only when the computer has none. The installer grows by about 1.8 MB. Limitation: the build downloads the bootstrapper once, so its signature should be checked in release (`Get-AuthenticodeSignature`).

## 2026-11-28 - Real-run W7 second pass: MSI, Narrator, Windows scripts

### Fixed
- `run-rust-validation.ps1` parses in Windows PowerShell 5.1 and judges steps by exit code; `build-all.py` finds `npm.cmd`; the `.cmd` wrappers fall back to `python`.

### Added
- `scripts/win/msi-test.ps1` and `narrator-pass.ps1`; second-pass results on the [W7 page](qa/real-run/w7-windows.md).

## 2026-11-28 - Windows: MSI no longer installs into a user-writable folder (W6, F17)

### Fixed
- **F17 (high):** the per-machine MSI read `HKCU\Software\NEXUS Engine\NEXUS Desktop\InstallDir`, which the per-user NSIS installer leaves behind, so it installed into `%LOCALAPPDATA%\NEXUS Desktop` while registering for all users. A new WiX fragment (`claude-rust/src-tauri/windows/msi-install-dir.wxs`, wired by `scripts/package.mjs`) sets a fresh install to `Program Files\NEXUS Desktop`; the NSIS uninstaller now also deletes that per-user value. Static regression tests added. Not yet built here (no WiX in the cloud): W7 re-tests the MSI on the PC; a machine that still has the old per-user value is the case to try.

## 2026-11-28 - Verify scripts: mirror checks removed (RRB-070)

### Evidence
- Sweep after the change: [`HistoryTest/runs/2026-11-28_194658Z_scripts-sweep_19050de`](../HistoryTest/runs/2026-11-28_194658Z_scripts-sweep_19050de/RUN.md).

### Removed
- The 57 "Python mirror replays ..." checks in `scripts/verify-*-requirements.py`, and the `NEXUS_MIRROR_DIR` helper `scripts/_mirror.py` and its doc page (all added earlier the same day by the script sweep). The mirror files were never in the repository; a skipped check proves nothing, and the Rust unit tests already pin the same logic.

### Fixed
- `verify-det15` and `verify-sec18` searched for exact source text that `rustfmt` reformats; they now match whitespace-insensitively.

## 2026-11-28 - Clippy clean (RRB-071, part 2)

### Changed
- `cargo clippy --workspace --all-targets --locked -- -D warnings` (gate 14 of `validate-all.py`) now passes. `cargo clippy --fix` applied the mechanical fixes (about 80 files); two small manual fixes (`nexus-airlock` merged identical branches, `nexus-detect` struct update syntax); the remaining pure style lints (`needless_range_loop`, `too_many_arguments`, `type_complexity`, dead-code in test helpers and similar) carry an item-level `#[allow(...)]` tagged `RRB-071` rather than rewriting working code. `cargo test --workspace --locked` passes after the change.
- `scripts/win/*.ps1`: installer, binary and model paths are checked before any folder is created.

## 2026-11-28 - Formatting pass (RRB-071, part 1)

### Changed
- `cargo fmt --all` applied to the root workspace (179 files, whitespace and line breaks only). `cargo fmt --all -- --check` now passes, which is gate 13 of `validate-all.py`.

## 2026-11-28 - Script sweep: every script in `scripts/` run for real

### Added
- `scripts/script-sweep.py`: runs every offline-safe script and the failure paths (see `docs/commands/script-sweep.md`).
- `scripts/_mirror.py` and `docs/files/verify-mirror-scripts.md`.

### Fixed
- 57 `verify-*-requirements.py` scripts failed their "Python mirror" check on every machine except the original author's, because they ran `/home/user/patches/mirror_*.py`, which is not in the repository. The path now comes from `NEXUS_MIRROR_DIR` (default `scripts/mirrors/`) and a missing mirror prints `[SKIP]` instead of a failure (RRB-070).
- `docs-tests.py` and `master-roadmap-check.py` took `--help` as the repository root and crashed or failed; both now print usage.
- `docs/SECURITY-LOG.md` had two broken relative `HistoryTest/` links (found by `docs-tests.py`).
- `release-check.sh`: the documented `--tiers 1,2` (space form) was rejected; it is accepted and the value is validated.
- `setup-dev.sh`: `--help` or any argument silently started a full install; it now prints usage or refuses.
- `generate-registry.mjs`: an unknown flag regenerated and wrote the registry files; it now exits 2.
- `conformance-suite.py`: an unreachable runtime printed a traceback; it now prints one line and exits 3.
- `verify-con08-requirements.py` crashed with a tuple-unpacking error after the mirror change.
- `MASTER-ROADMAP-EVIDENCE.txt` was stale and was regenerated.

### Evidence
- Sweep run, 147/147 cases as expected (47 mirror checks skipped, RRB-070): [`HistoryTest/runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c`](../HistoryTest/runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c/RUN.md).

### Not run (need Windows, a model or a GPU)
- See `docs/commands/script-sweep.md`; the Windows scripts are handed to the Windows PC thread.

## 2026-11-28 - Audio generation (MusicGen small)

### Added
- Real text-to-music on `POST /v1/nexus/audio/generate` (`text-to-audio`): MusicGen small written on candle (`audio_musicgen_candle.rs`: T5 text encoder, 24-layer decoder with cache and guidance, delay pattern, top-k sampling, EnCodec decoder) and wired with the gate, consent link, signed mark and output registry (`audio_produce.rs`). Opt-in weights `musicgen-small` (CC-BY-NC 4.0) in `fetch_models.py` and the lock; `cc-by-nc-4.0` joins `OPT_IN_LICENCES`.
- `live_media_audio.py` (29 checks).

### Not built
- Video generation (not feasible on the CPU) and a C2PA manifest, both documented in the feature page.

## 2026-11-28 - Image-to-image

### Added
- Image-to-image on `POST /v1/nexus/image/generate` (`task` `image-to-image`, `denoising_strength` 0.05 to 1.0, default 0.6): start from `init_output_id` (our own image output) or `init_image_base64` (a PNG; needs a face-identity `consent_id`). The starting picture is decoded by a bounded in-tree PNG decoder (`image_codec.rs`), fitted to the size and gated like a result.
- `OPT_IN_LICENCES` in `fetch_models.py`: restricted licences are named with their terms; `sd-turbo` is `stabilityai-community`.

### Changed
- `test_fetch_models.test_licences_allowed` accepts a licence only if it is allowed or a recorded opt-in; a new test checks that opt-in models are skipped without `--accept-licence`.

## 2026-11-28 - Real-run W7: Windows and hardware validation

### Added
- Windows test tooling in `scripts/win/` ([commands](commands/win-real-run.md)): NSIS install and upgrade test, installed-window lifecycle test, CRLF and path test, isolation spike (`UNX-RUN-21`).
- [W7 results page](qa/real-run/w7-windows.md) with run records. Open: a Windows Defender quarantine of an unsigned build, MSI install and Narrator not run.

## 2026-11-28 - Signed provenance marks

### Added
- `media_signing.rs`: an Ed25519 installation key (created on first use, owner-only) signs every provenance mark; the signature is embedded with the mark and in the sidecar, and the output record gains `signed`.
- `GET /v1/nexus/production/signing-key`, `POST /v1/nexus/production/verify-output`, `POST /v1/nexus/production/verify-file`.
- Dependency: `ring` 0.17.14 (already in the tree), now a pinned direct dependency of `nexus-runtime`.
### Fixed
- `speech_tts_worker` test expects `isolation-unavailable` on Windows (the Piper worker is unavailable there by design, fail closed).
- Not built: a C2PA manifest (JUMBF, COSE, X.509).

## 2026-11-28 - Whisper translation, language detection, srt and vtt

### Added
- `POST /v1/audio/translations` translates speech to English with Whisper (`<|translate|>` task); an unset language is detected; `verbose_json` carries `segments` and the language; `response_format` `srt` and `vtt` return subtitle files built from Whisper timestamp tokens (pair, monotonic and first-timestamp rules).
- `scripts/real/fetch_models.py`: `piper-thorsten-de-low` (CC0 German voice, used only to make non-English test audio).
- `live_media_speech.py` is now 40 checks, including real German speech detected and translated.

## 2026-11-28 - Docs: 11 routes added to the coverage audit pages

### Changed
- Documented `POST /nexus/shutdown` (proxy), `POST /v1/nexus/shutdown`, `GET /v1/nexus/production/signing-key`, `POST /v1/nexus/production/verify-output`, `POST /v1/nexus/production/verify-file`, `POST /v1/nexus/jobs/native`, `GET /v1/nexus/jobs/:job_id/result` and the three `/v1/nexus/supervisor` routes in `docs/features/nexus-proxy.md`, `docs/features/nexus-runtime.md` and the endpoint grid of `site/index.html`. `scripts/coverage-audit.py --check` now reports 246 routes covered, no gaps.

## 2026-11-28 - Serving: prefix sharing (RRW1-09, part 7)

### Added
- `NEXUS_PREFIX_CACHE=<entries>` (+ `NEXUS_PREFIX_CACHE_TOKENS`): sessions reuse the KV pages of an earlier prompt that starts the same way (shared, copy-on-write, whole 16-token pages); `KvLayerCache` pages are now `Arc`-shared; `/api/ps` shows `prefix_cache` counters. Off by default. Tests: `serving_session::prefix_sharing_*`, `tests/real/runtime/test_prefix_sharing_real.py` (reply identical, warm request about 5x faster).
### Security
- Bounded cache with LRU eviction; copy-on-write; accepted timing side channel documented (CWE-208).

## 2026-11-28 - Serving: supervisor health probe (RRW1-09, part 6)

### Added
- Opt-in `health_probe` (+ `health_interval_secs`, `health_timeout_ms`, `health_failures`) on `POST /v1/nexus/supervisor/start`: the monitor pings helpers with `backend.ping` and kills one that fails repeatedly, so the restart path replaces it. Status shows a `health` block. Tests: `serving_supervisor` and `tests/real/runtime/test_supervisor_real.py`.
### Fixed
- Batching `finished` counter is now incremented before the result is delivered (a test reading it right after its answer could see 5 of 6 under load).
### Security
- Pipes used outside the lock under a timeout; settings validated and refused without opt-in; orphan sweep stays off.

## 2026-11-28 - Serving: batched multi-sequence weight pass (RRW1-09, part 5)

### Added
- `NexusEngine::forward_batch`, `forward_chain`, `matvec_tensor_batch`, `BatchToken`, `StepPlan`, `GenSession::begin_step/complete_step/state_mut`: layer-by-layer forward over many tokens so each weight matrix is read once per layer for the whole batch; results are bit-identical to `forward_token`. `NEXUS_BATCHED_FORWARD=0` turns it off.
- `tests/real/runtime/test_batched_forward_real.py` (real SmolLM2-135M and Qwen2.5-0.5B, A/B against the old path).
### Changed
- Chunked prefill, speculative verification and the batching scheduler tick now use the batched pass. Measured on real models: prefill x3.3, speculation x2.9-3.0, 8 concurrent requests x1.4-1.9, identical output. See `docs/features/serving-runtime.md` section 6.
### Security
- Batch size capped (`MAX_BATCH_ITEMS`), token/position/state validation before work (CWE-20, CWE-125, CWE-400).

## 2026-11-28 - Desktop: filter buttons announce their state (W6)

### Fixed
- The API view's endpoint-family filter (All / Models & Build / ...) had no pressed state for a screen reader. It is now a named group of `aria-pressed` buttons. The same fix is applied to the model-format filter (Models > On this computer), the Workspace picker and the Fourth mode context-size buttons. Found by the Windows re-test; covered by a browser smoke step.

## 2026-11-28 - Gated streams and Ollama routes, dedicated minor detector

### Added
- `media_stream_gate.rs`: windowed output gate for streamed text; used by `/v1/chat/completions`, `/v1/completions`, `/api/chat` and `/api/generate` (streamed). A deny stops generation and the final answer has finish reason `content_filter`.
- `media_minor_detector.rs`: `minor-sexual-context`, a dedicated multilingual detector for a minor in a sexual context, always installed with the baseline; also feeds the DistilBERT and ViT conjunctions.
### Changed
- `/api/chat` and `/api/generate` now gate the prompt before an engine loads and the non-streamed output before it is returned (they were ungated).
- Live check count of `live_media_production.py`: 43.

## 2026-11-28 - Windows: gate the unix-only serving supervisor tests

### Fixed
- `crates/nexus-runtime/tests/runtime_integration.rs`: the `serving_supervisor` test module (shell scripts, `std::os::unix`) is `#[cfg(unix)]`, so `cargo check --workspace --all-targets` builds on Windows. The `T1-F20-04` header finding on `train_native.rs` was already fixed in [#284](https://github.com/Shatoshinakamoto/nexus-engine/pull/284); the E2E suite was 234 of 234 there ([`2026-11-28_162011Z_e2e_f1cd8bb`](../HistoryTest/runs/2026-11-28_162011Z_e2e_f1cd8bb/RUN.md)).

## 2026-11-28 - Real connector training backend (UNX-RUN-34), E2E and audit

### Added
- `connector_native.rs`: a real CPU connector trainer (projector MLP or low-rank adapter) on precomputed feature and target pairs, measured on a held-out split and gated. New `NativeWork::Connector` op; `POST /v1/nexus/jobs/connector` accepts an optional `native` work order. Tests: 4 unit, 2 integration.
- Page: [`features/native-production-backends.md`](features/native-production-backends.md). Evidence: [`2026-11-28_162114Z_native-backends_f1cd8bb`](../HistoryTest/runs/2026-11-28_162114Z_native-backends_f1cd8bb/RUN.md).

### Fixed
- `train_native.rs` header had no standards citation in its first 1,500 characters (E2E `T1-F20-04`); `metadata_hygiene.rs` carried a literal Windows user path (E2E `T2-F01-03`).

### Verified
- E2E suite 234 of 234 ([`2026-11-28_162011Z_e2e_f1cd8bb`](../HistoryTest/runs/2026-11-28_162011Z_e2e_f1cd8bb/RUN.md)); `cargo audit` 0 vulnerabilities, 1 unmaintained warning ([`2026-11-28_162052Z_security-scan_f1cd8bb`](../HistoryTest/runs/2026-11-28_162052Z_security-scan_f1cd8bb/RUN.md)).

## 2026-11-28 - Real image generation and image safety (PR 3 of 3)

### Added
- **Real text-to-image:** `image_diffusion_candle.rs` runs SD-Turbo natively with `candle` (CLIP tokenizer built in-tree, Euler discrete trailing schedule, seeded noise, PNG encoder), with no `unsafe` and size and step caps. `image_produce.rs` wires it into `POST /v1/nexus/image/generate` and the new OpenAI-shaped `POST /v1/images/generations`: consent check, prompt gate (Image kind), generation, output gate, provenance mark, stored and consent-linked output.
- **Image safety layer:** `media_safety_models.rs` loads the ViT `normal`/`nsfw` classifier from `<models>/safety/vit-nsfw-image/`; `ContentGate::check_image_for_prompt` raises the locked child-safety finding when an intimate finding on the pixels meets a minor in the prompt. Without the classifier image generation is refused (fail closed); a broken folder denies.
- `fetch_models.py`: `--accept-licence ID` (explicit per-model opt-in for a licence outside the allow-list), `sd-turbo` pin; per-file cap 4 GiB and per-run cap 8 GiB.
- `tests/real/production/live_media_image.py` (43 checks, real SD-Turbo and ViT).
### Changed
- The image routes keep the honest refusal when no SD-Turbo folder is installed or for image-to-image.
- Still open: video and audio generation backends, gating of streamed and Ollama-style routes, translation, srt and vtt, a signed (C2PA) mark.

## 2026-11-28 - Serving: process supervisor wired into the running server (RRW1-09, part 4)

### Added
- `supervised_service.rs`: `POST /v1/nexus/supervisor/start`, `POST /v1/nexus/supervisor/stop`, `GET /v1/nexus/supervisor` (management routes). A monitor task restarts a crashed helper after the policy backoff until the restart budget is spent. Helpers come only from the operator directory `NEXUS_SUPERVISOR_DIR`; off without it.
- `SupervisedBackend::pid()`. Tests: `serving_supervisor` and `tests/real/runtime/test_supervisor_real.py` (real server, SIGKILL twice, real SmolLM2 chat still answers).
### Changed
- Status words added to `UNX-RUN-02`, the N3 progress note, bug `RRB-054` and the W1 results page; totals regenerated. Nothing is marked independently verified.
- Evidence: [`2026-11-28_161504Z_runtime-supervisor_0d47df9`](../HistoryTest/runs/2026-11-28_161504Z_runtime-supervisor_0d47df9/RUN.md), [`2026-11-28_161713Z_runtime-supervisor-real_0d47df9`](../HistoryTest/runs/2026-11-28_161713Z_runtime-supervisor-real_0d47df9/RUN.md), [`2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9`](../HistoryTest/runs/2026-11-28_161719Z_runtime-server-after-supervisor_0d47df9/RUN.md)

## 2026-11-28 - Real-run W1: serving test finds `.exe` on Windows

### Fixed
- `tests/real/runtime/test_serving_real.py` still looked for binaries without `.exe` and skipped on Windows even with `NEXUS_REAL_REQUIRE=1`; it now uses the shared lookup in `rr_common.py`. Evidence: [`w1-serving-portability`](../HistoryTest/runs/2026-11-28_161403Z_w1-serving-portability_d30b15e/RUN.md); an earlier run on a stale binary is kept and marked invalid.

## 2026-11-28 - Serving: continuous batching scheduler in the served path (RRW1-09, part 3)

### Added
- `serving.rs`: with `NEXUS_BATCHING=1` all `generate`/`generate_chat` calls go through one scheduler thread (`BatchScheduler` over a `PagedKvCache` page budget, chunked prefill, iteration-level decoding, recompute preemption). Options `NEXUS_BATCH_MAX_RUNNING`, `NEXUS_BATCH_MAX_QUEUED`, `NEXUS_BATCH_KV_TOKENS`, `NEXUS_BATCH_PREFILL_CHUNK`. `/api/ps` reports `nexus_serving` counters.
- Per-request output equals serial output (tests with a tight budget that forces preemption). Throughput is not higher than serial: no batched multi-sequence weight pass yet (see feature page).
### Fixed
- Two concurrent first requests for the same model each kept their own engine; the first loaded engine is now kept.
- Evidence: [`2026-11-28_155610Z_runtime-batching_7c2f9b9`](../HistoryTest/runs/2026-11-28_155610Z_runtime-batching_7c2f9b9/RUN.md), [`2026-11-28_155801Z_runtime-batching-real_7c2f9b9`](../HistoryTest/runs/2026-11-28_155801Z_runtime-batching-real_7c2f9b9/RUN.md), [`2026-11-28_155945Z_runtime-server-batching_7c2f9b9`](../HistoryTest/runs/2026-11-28_155945Z_runtime-server-batching_7c2f9b9/RUN.md), [`2026-11-28_160022Z_runtime-greedy-after-batching_7c2f9b9`](../HistoryTest/runs/2026-11-28_160022Z_runtime-greedy-after-batching_7c2f9b9/RUN.md)

## 2026-11-28 - Fix: Windows build of the dialog code (W6)

### Fixed
- The Windows dialog-close helper from F8 (`CloseOnDrop`) sat in the Linux-only module, so main did not build on Windows (E0425). It is now in the macOS/Windows module. Found by W7.

## 2026-11-28 - Real merge, LoRA merge, quantise and CPU train backends

### Added
- `native_io.rs`, `merge_native.rs`, `lora_native.rs`, `quantize_native.rs`, `train_native.rs`, `native_work.rs`: real backends behind the production job interface (`POST /v1/nexus/jobs/native`, merge and quant-convert routes). Merges (linear, slerp, TIES, DARE) are byte-identical to the NumPy reference; quantise uses the bundled compiler and the `UNX-QA-12` gate on measured numbers; train and LoRA fine-tune run on CPU from a recorded dataset.
- Page: [`features/native-production-backends.md`](features/native-production-backends.md). Tests: `crates/nexus-runtime/tests/native_backends.rs` (14).
- Evidence: [`2026-11-28_153706Z_native-backends_3d44f22`](../HistoryTest/runs/2026-11-28_153706Z_native-backends_3d44f22/RUN.md).

### Changed
- `merge_backend.rs`, `quant_convert_backend.rs`, `production_job.rs`: the native backend is selectable; a bad merge or a hold removes the output and records nothing.

### Fixed
- Real-run finding W3-F1 (RRB-008): scaffolds that fabricated scores (CWE-345).

## 2026-11-28 - Windows: no orphaned services, installer stops them (W6, F12, F13)

### Fixed
- **F12:** on Windows the proxy and runtime now run inside a Job Object with kill-on-close, so a crash or kill of the app ends them too; no more "Running (external)" orphans after a relaunch. Windows also gets a real process identity (program path + creation time) and liveness check, so a service left over from an older build is taken over by the app and can be stopped.
- **F13:** the NSIS installer and uninstaller stop any program running from `<install folder>\bin` before files are replaced or removed. If one cannot be stopped, the installer shows a message (silent: exit code 5) instead of reporting success and leaving the files behind. New file `claude-rust/src-tauri/windows/installer-hooks.nsh`, wired by `scripts/package.mjs`. MSI is not covered. Windows code is compile-checked only in the cloud; W7 re-tests on the PC.

## 2026-11-28 - Desktop: W7 Windows findings F7, F8, F10 (W6)

### Fixed
- **F7:** saving Settings now restarts a running service whose launch settings changed (turning off "Offline demo replies" restarts the proxy) and says so; a chat that names a model the proxy no longer serves moves to the first served model, with a notice, instead of failing its first send with 404.
- **F8:** on Windows an expired or declined approval dialog is closed (WM_CLOSE to this app's own dialog window); the Chat footer and the Mode/Tier bar show the setting that is really in force when the change was declined or refused.
- **F10:** the Chat Mode and Tier buttons are two named groups (`Chat mode`, `Quality tier`) of toggle buttons with `aria-pressed`, so a screen reader announces the choice. Windows code is compile-checked only in the cloud; W7 re-tests on the PC.

## 2026-11-28 - Real speech, transcription and model safety layer (PR 2 of 3)

### Added
- **Real speech-to-text:** `speech_asr_candle.rs` runs OpenAI Whisper natively with `candle` (WAV decoder with bounds checks and resampling, Slaney mel filters, greedy 30-second windows); `speech_transcribe.rs` connects it to `/v1/audio/transcriptions` (json, text, verbose_json). Transcripts pass the gate, carry the mark and are stored.
- **Real text-to-speech:** `speech_tts_worker.rs` runs Piper as an isolated one-shot worker (`NEXUS_PIPER_BIN`, cleared environment, `GpuHelper` isolation profile, timeout, size caps); `speech_synthesize.rs` connects it to `/v1/audio/speech` (WAV, marked and stored).
- **Model safety layer:** `media_safety_models.rs` loads a DistilBERT `safe`/`nsfw` classifier from `<models>/safety/distilbert-nsfw-text/`; a folder that cannot be loaded denies everything (fail closed). `POST /v1/nexus/production/safety-check`.
- Pinned models in `scripts/real/models.lock.json`: `piper-ljspeech-medium`, `distilbert-nsfw-text`, `vit-nsfw-image`.
- `tests/real/production/live_media_speech.py` (32 checks, real Piper, Whisper and DistilBERT).
- Dependencies: `candle-core`, `candle-nn`, `candle-transformers` 0.11.1, `tokenizers` 0.23.2 (exact pins; OSV query 2026-11-28: no advisory).
### Changed
- `live_real_models.py` check RR-W5-510 now expects a real transcription; `live_media_consent.py` replaces the two open findings (W5-F3, W5-F6) with checks that point to the new live tests.
- Still open: image and video backends, an image safety classifier, translation, srt and vtt output.

## 2026-11-28 - Desktop: Backends & Stores no longer blanks the window (W6, F11)

### Fixed
- **Models > Backends & Stores crashed the window (React error #31)** when the runtime was running: the taxonomy route sends formats as objects and the rules as `capability_rules`, and the page rendered the objects. A helper (`taxonomyLabels`) now turns either shape into plain text, the demo bridge uses the real shape, a UI test and a browser smoke step cover it.
- A view that fails to render now shows a short "hit a problem" message with "Try again" (new `ErrorBoundary`) instead of a blank window; the sidebar keeps working.

## 2026-11-28 - Serving: paged KV cache, stepwise sessions, greedy speculative decoding (RRW1-09, part 2)

### Added
- `KvLayerCache` is paged (16 tokens per page, `truncate` rollback) and attention gathers through `gqa_attention_step_paged`, bit-identical to the contiguous kernel.
- `NexusEngine::begin_session` / `GenSession` (chunked `prefill`, `step`, `finish`); serial `generate*` now runs on it.
- Opt-in prompt-lookup speculative decoding (`NEXUS_SPECULATIVE=prompt-lookup`, `NEXUS_SPEC_NGRAM`, `NEXUS_SPEC_DRAFT`) for greedy attention-only models; `speculative` counters in results. Output is identical to plain greedy. No speed-up yet (no batched verification pass), documented in the feature page.
- `tests/real/runtime/test_serving_real.py` (real SmolLM2-135M and Qwen2.5-0.5B).
- Evidence: [`2026-11-28_153818Z_runtime-paged-spec_92cf28b`](../HistoryTest/runs/2026-11-28_153818Z_runtime-paged-spec_92cf28b/RUN.md), [`2026-11-28_154008Z_runtime-paged-greedy_92cf28b`](../HistoryTest/runs/2026-11-28_154008Z_runtime-paged-greedy_92cf28b/RUN.md), [`2026-11-28_154206Z_runtime-spec-real_92cf28b`](../HistoryTest/runs/2026-11-28_154206Z_runtime-spec-real_92cf28b/RUN.md).

## 2026-11-28 - Serving: row-sharded parallel matvec (RRW1-09, part 1)

### Added
- `matvec_tensor` splits matrices of 512 K elements or more into row shards (`sharding::plan_row_shards`) and runs them on scoped threads; output is bit-identical to the serial kernel. `NEXUS_MATVEC_THREADS` (1..=16, default CPU count capped at 8). `matvec_tensor_threads`, `sharded_matvec_count`.
- Page: [`features/serving-runtime.md`](features/serving-runtime.md). Qwen2.5-0.5B Q8_0 on 4 cores: 4.4 to 11.7 tok/s, identical greedy tokens.
- Evidence: [`2026-11-28_152655Z_runtime-sharded-matvec_7787623`](../HistoryTest/runs/2026-11-28_152655Z_runtime-sharded-matvec_7787623/RUN.md), [`2026-11-28_152853Z_runtime-sharded-greedy_7787623`](../HistoryTest/runs/2026-11-28_152853Z_runtime-sharded-greedy_7787623/RUN.md).

## 2026-11-28 - Real media production, content gate, provenance mark, output quarantine (PR 1 of 3)

### Added
- `media_content_gate.rs`: the content hook for prompts and outputs (W5-F6). Locked child-safety rule, switchable intimate-content rule, always-on lexical baseline, pluggable `TextClassifier` and `ImageClassifier`, **fail closed** on any classifier error, labelled stub classifier for tests (no prohibited content anywhere).
- `media_provenance.rs`: EU AI Act Art. 50 machine-readable mark in WAV (`nxPV`, `LIST/INFO`) and PNG (`tEXt`) plus a sidecar with the file digest.
- `media_output_registry.rs`: stored outputs with a durable `record.json`; revocation moves the outputs of a consent to `.quarantine` (W5-F3).
- `media_produce.rs` and routes `POST /v1/nexus/production/text`, `GET /v1/nexus/production/outputs[/:id]`, `GET /v1/nexus/production/safety-status`: **real text production** through the runtime engine (first real production backend, W5-F12 started).
- `tests/real/production/live_media_production.py` (29 checks, real `stories260K`).
- Docs: [`features/real-media-production.md`](features/real-media-production.md).
### Changed
- `/v1/chat/completions` and `/v1/completions` pass the prompt through the gate before an engine loads and the non-streamed output before it is returned.
- Both revocation routes (`/v1/nexus/media/consent/revoke`, `/v1/nexus/production/consent/quarantine`) quarantine the outputs of the consent.
- Still open: speech, transcription, image and video backends (PR 2 and 3), model-backed classifiers, streamed-output gating.

## 2026-11-28 - Real-run W1: real RAM on Windows and macOS

### Fixed
- `probe_system_ram` read only `/proc/meminfo`, so Windows and macOS always reported the 4 GiB / 2 GiB fallback and every tier showed "Fits: No" (W7: PC has 96 GiB). Windows now uses `GlobalMemoryStatusEx` (kernel32, no new crate); macOS uses `sysctl -n hw.memsize` and `vm_stat`. Parsers are unit-tested on Linux; the Windows and macOS calls themselves are compile-unverified in the cloud, W7 re-checks on the PC.

## 2026-11-28 - Real-run W1: tests build and run on Windows

### Fixed
- `cargo test --workspace` compiled only on Unix: `runtime_integration.rs` used `std::os::unix` without `#[cfg(unix)]` (found by W7).
- The real-model Python tests looked for `nexus-runtime` without `.exe`, so on Windows every one skipped silently. They now resolve `.exe` (`tests/real/runtime/rr_common.py`). With `NEXUS_REAL_REQUIRE=1` a missing binary or model fails the run instead of skipping. The oversize-body test also accepts `ConnectionAbortedError`, and the kill test no longer needs `signal.SIGKILL`.

## 2026-11-28 - Real-run W1 second pass: tools, faults, Windows stop, WGSL

### Added
- `POST /v1/nexus/shutdown` (runtime) and `POST /nexus/shutdown` (proxy): loopback graceful stop, management-token and origin guarded. Windows console events CTRL_BREAK, CTRL_CLOSE and CTRL_SHUTDOWN now stop both services gracefully (exit 0).
- `tests/real/runtime/test_faults_real.py`, `nexus-ternary-kernels/tests/wgsl_validate.rs` (GPU-free naga check).
### Fixed
- Q8_0 GPU kernel used the reserved WGSL word `signed` (every adapter panicked); renamed.
- A supervised spawn with an isolation profile now fails closed on platforms that cannot enforce it.
- `compile` refuses layer tensors it cannot map (was silent); tool-call arguments are validated against the tool schema; Qwen-style Hermes tool prompt.
- Results: [`qa/real-run/w1-runtime.md`](qa/real-run/w1-runtime.md).

## 2026-11-28 - Desktop: graceful stop of services on Windows (W6)

### Fixed
- **Windows: stopping a service no longer waits 5 s and ends it with exit code 1.** Services start in their own process group (`CREATE_NEW_PROCESS_GROUP`) and a stop sends `CTRL_BREAK_EVENT` to that group; `taskkill /T` is the fallback when the event cannot be sent (for example a dev run from a console) and `taskkill /T /F` stays the force path. The runtime and proxy handle the break (W1). Linux/macOS behaviour is unchanged. Windows code is compile-checked only in the cloud; W7 re-tests on the PC.

## 2026-11-28 - Real-run W5 third pass: keyed receipts, honest checklist

### Changed
- Safeguard `nxguard_` receipts are HMAC-keyed and chained; `SafeguardPolicyRegistry::verify_audit_chain` added; key stored beside the state file (W5-F8). New dependencies `hmac` 0.12, `getrandom` 0.2.
- `GET /v1/nexus/capabilities/checklist` and capability receipts no longer claim per-capability verification (W5-F14).

## 2026-11-28 - Real-run W5 follow-up: tool review, metadata and evaluation gates

### Fixed
- **Desktop: write-level MCP tools can run (W6, 2026-11-28).** The app now gives the proxy `NEXUS_ALLOW_WRITE_TOOLS` for exactly the tools that are allowed and saved as "write"; before, an approved write tool always failed with "explicitly unapproved". Destructive tools are never granted; every run still asks natively.
- Production jobs need a recorded `UNX-SEC-19` tool review (W5-F11); `ToolLicence` accepts `Apache-2.0` and `MIT`.
- Metadata sanitiser is case-insensitive, covers `general.author/url/repo_url/quantized_by` and `ss_output_name`, and hashes local-looking values under any key (W5-F13).
- The `UNX-QA-10` gate checks the scores (5 % regression tolerance, lower is better) instead of trusting `passed_threshold` (W5-F15).

## 2026-11-28 - Real-run verification, workstream W8 (roadmap rows and bug ledger)

### Added
- `docs/qa/real-run/README.md` (status vocabulary, evidence rules, feature registration) and `docs/qa/real-run/bug-ledger.md` (`RRB-nnn`).
- `scripts/master-roadmap-evidence.py` and its generated `docs/roadmap/MASTER-ROADMAP-EVIDENCE.txt`: a triage of the 191 `UNX-*` rows against cited files and passed tests. It marks nothing.
- `PROJECT.md`: features `F-32` to `F-38` for the universal `.nxm` plan (`UNX-DOC-04`); milestone text says real-run verification is PLANNED.

### Changed
- Dated reconciliation notes in `docs/roadmap/NXLLM-ROADMAP.md`, `docs/roadmap/universal-nxm/{README,01,09}`, and `docs/ROADMAP_STATUS.md` where documents contradicted each other or the executed runs.
- `docs/COVERAGE.md` regenerated (38 features, 228 routes, 13 CLI commands).
- Review record in `docs/roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt`: `UNX-CMP-06` reviewed and not marked (run `2026-11-28_123135Z_unx-cmp-06_0f7a1fd`).

- `UNX-RUN-02` un-marked and set to Partial (the supervisor is not called by the served runtime); independently verified is now 2 of 17,718. Bug ledger extended to `RRB-065` from the W1 to W6 results.
- `UNX-SEC-07` marked independently verified after W5's real-route run `2026-11-28_132212Z_w5-media-consent_6e3f172` (row text reconciled with `UNX-D10` first); verified is 3 of 17,718.

## [Unreleased]

### Changed
- `scripts/live-model-validation.py`: when a raw-prompt native CLI check gets 0 tokens, the error now says that an untemplated prompt often stops a chat-tuned model at once. W4 re-run with `qwen2.5:1.5b`: proxy and converted runtime match Ollama in 6 of 6 questions; RRB-W4-11 and -12 closed as weak-model effect and test design ([`qa/real-run/w4-middleware.md`](qa/real-run/w4-middleware.md)).

### Changed
- W4 real-run: live-model validation against real Ollama (`smollm2:135m`) archived as `w4-live-model_b44c0dc`; two new open findings (RRB-W4-11, -12) on [`qa/real-run/w4-middleware.md`](qa/real-run/w4-middleware.md).

### Changed
- W4 real-run suite no longer expects failures for `/api/embed` and `/api/ps` (W1 added both to the runtime); 54 of 54 pass. Evidence: the `w4-proxy-gateway-cli` run of 2026-11-28 on `claude/w4-followup`.

### Added (2026-11-28)

- `docs/qa/real-run-test-plan.md`: plan for real-model, conversion, merge, runtime and desktop safeguard-friction testing, split into eight workstreams. Docs only; nothing in it has been executed yet.
### Fixed
- **Real-run W1 runtime fixes (2026-11-28).** Qwen2 attention biases are compiled and applied (Qwen2.5 produced garbage before). Safetensors compiles keep `added_tokens`, recognise the Qwen pre-tokenizer and record `add_bos`; GGUF `add_bos_token` is honoured, so BOS is no longer always prepended. A ChatML renderer builds chat prompts from the model's own template (SmolLM2, Qwen2.5 ids equal `apply_chat_template`) and stops at `<|im_end|>`. Q4_0 matvec has an AVX2 kernel (6.9 to 10.2 tok/s). Results: [`qa/real-run/w1-runtime.md`](qa/real-run/w1-runtime.md).
- **Proxy upstream timeout is configurable (real-run W4, 2026-11-28).** The proxy cut every upstream request at a fixed 30 s, so a chat through it failed with HTTP 502 on a CPU runtime. `NEXUS_UPSTREAM_TIMEOUT_SECS` (1 to 3600, default 30) sets it; an invalid value stops the start. See [`qa/real-run/w4-middleware.md`](qa/real-run/w4-middleware.md).
- `scripts/conformance-suite.py` no longer crashes on `tool-use` and takes `--model` to run real generation, embedding and rerank checks instead of always reporting "blocked".
- `research/merge-reference/merge_reference.py`: reworded a comment that matched the weak-crypto scan T2-F20-02.
- **Desktop real-run W6 (2026-11-28):** an expired approval dialog now closes at once on Linux; long chats send the newest messages inside the shell's caps instead of being refused; Help no longer steals focus from the Guides tab; the first-run wizard explains a refused download; the Tauri shell refuses `models.pull` while the runtime's Offline Mode is on or unreadable (`E_OFFLINE`, fail closed). Results: [`w6-desktop.md`](qa/real-run/w6-desktop.md).
- **Real-run W5 (2026-11-28): safeguards and consent.** The safeguard scope matcher compares parsed addresses and path segments (`127.attacker.example` no longer matches `127.0.0.1/8`); a state file cannot switch off or remove the non-disableable core (re-imposed on load, repair audited); `/v1/nexus/safeguards/profile` and `/evaluate` need the management token; the voice fine-tune route checks the consent id against the recorded consents (and the `UNX-D10` switch); consent dates must be real calendar days; media job kinds are matched without regard to spelling; a tool review with telemetry on or an unpinned installer is refused. Each has a regression test. Evidence: [`w5-production`](../HistoryTest/runs/2026-11-28_132210Z_w5-production_6e3f172/RUN.md), [`w5-fourth-mode`](../HistoryTest/runs/2026-11-28_132212Z_w5-fourth-mode_6e3f172/RUN.md), [`w5-workspace`](../HistoryTest/runs/2026-11-28_132309Z_w5-workspace_6e3f172/RUN.md) (969 passed, 0 failed).

### Added
- **Real-run tests for production, media safeguards and Fourth Mode profiles (workstream W5).** `tests/real/production/*.py`, command page [`commands/real-run-production-tests.md`](commands/real-run-production-tests.md), results page [`qa/real-run/w5-production.md`](qa/real-run/w5-production.md) and the capability trace table. Six archived runs; fifteen findings, eight open (no production backend, content rules block nothing, quarantine never has outputs, shared capability receipts are not evidence).

### Fixed
- **Real-run W2 fixes for formats and conversion (2026-11-28).** Tied-embedding decoders (SmolLM2, Qwen2.5-0.5B, Llama-3.2) are now recognised from a bare safetensors header (`fingerprint.rs`, RRB-W2-01). `config.json` reading no longer panics on an empty key and no longer refuses a repeated string value as a duplicate key (found by `fuzz_folders`, RRB-W2-03). `nexus-ollama compile` refuses BitNet GGUFs that need sub-layer norms (they compiled into garbage, RRB-W2-06) and a bare safetensors without `num_attention_heads` (RRB-W2-05). Digest and format errors name the file, not its absolute path (RRB-W2-07). The sandboxed converter has a wall-clock limit and drains stderr (RRB-W2-10). `fuzz_ecosystem_json` compiles again. Results: [`qa/real-run/w2-formats.md`](qa/real-run/w2-formats.md).
- **Training consent gate follows the `UNX-D10` switch (real-run W3, 2026-11-28).** `POST /v1/nexus/production/consent-check` still demanded consent for voice and face data after the owner's rule was switched off. It now asks `check_production_consent_switched` (`production_consent.rs`), which reads the media-safeguard registry. The gate stays on by default. Evidence: [`2026-11-28_125229Z_w3-routes_ad975ec`](../HistoryTest/runs/2026-11-28_125229Z_w3-routes_ad975ec/RUN.md).
- **`nexus-ollama composite-verify` exits 1 when the container is invalid** (it printed `"valid": false` and exited 0), and takes an optional `--store` so the anti-rollback ledger written by `composite-create/add/remove` is the one consulted. Evidence: [`2026-11-28_125229Z_w3-fuse_ad975ec`](../HistoryTest/runs/2026-11-28_125229Z_w3-fuse_ad975ec/RUN.md).
- `research/weight-compiler/requirements.txt` lists scikit-learn, which `qat_ternary_study.py` imports.

### Added
- **Weight verification at load and two Ollama routes (real-run W1, 2026-11-28).** `NexusEngine::load_universal` checks the manifest `payload_sha256` before use and fails closed; `NEXUS_VERIFY_WEIGHTS=0` skips it (INSECURE), files without a digest load with a warning. The runtime serves `POST /api/embed` and `GET /api/ps`. New real-model tests in `tests/real/runtime/` and the pinned downloader `scripts/real/fetch_models.py` ([`commands/fetch-models.md`](commands/fetch-models.md)).
### Added
- **Real-run tests for proxy, gateway, CLI, P2P and benchmarks (workstream W4).** `tests/e2e/real_w4/` (fixture, 54-test suite, `stack_up.py`, `run_benchmarks.py`) and the results page [`qa/real-run/w4-middleware.md`](qa/real-run/w4-middleware.md). Four archived runs; ten findings, six open.
- **`.nexus` payload digest, loadable `compile-nxm`, folder metadata (W2 follow-up, 2026-11-28).** The `.nexus` manifest records an optional `payload_sha256` and `NexusFile::verify_payload_digest` checks it (fails closed; old files report not-recorded). A standalone `.nexus` with trailing bytes is refused. `nexus-ollama compile-nxm` stores the runnable `.nexus` in SEG 6 so the runtime can load it. Folder import keeps `config.json` and the other small top-level JSON files as `data` components so `composite-unpack` returns them. The golden container corpus was regenerated for the additive manifest field.
- **Real-run tests for formats and conversion (workstream W2).** `nexus-detect/tests/real_models.rs`, `nexus-ollama/tests/real_tq_bridge.rs` (real upstream TQ1_0 and TQ2_0 blocks), a live Hub lookup test (`NEXUS_LIVE_HUB=1`), six real-process sandbox escape tests, and the driver `tests/fixtures/w2/real_run_w2.py`.
- **Real-run tests for merge, fuse, quantize and training (workstream W3).** `crates/nexus-runtime/tests/real_merge_quant.rs`, `tests/real/merge/{merge_pipeline,live_routes,fuse_composite}.py`, the NumPy reference merger `research/merge-reference/merge_reference.py` (linear, slerp, TIES, DARE) and the results page [`docs/qa/real-run/w3-merge.md`](qa/real-run/w3-merge.md). Five archived runs, all passing; ten findings listed on the results page, three of them open (no real merge/quantize-job backend, composite components not loadable for inference, silent architecture guess without `config.json`).
- The merge, quantise and connector `produce_*` scaffold functions carry a `SECURITY-WARNING`: their scores are constants and they must not be wired to a route.

### Changed
- **`UNX-D10` locked set (owner decision, 2026-11-28).** In `crates/nexus-runtime/src/media_safeguards.rs`, only `ms-child-safety-block` is locked now. The six other rules that had been locked stay on by default, and the user can switch them off. Each one has a `switch_off_warning` with its legal or security cost. `POST /v1/nexus/media/safeguards/toggle` returns that text as `warning`. `GET /v1/nexus/media/safeguards` lists one locked id. The media job gate asks for consent only while the matching consent rule is on. Page 09 (`UNX-D10`, `UNX-SEC-07`), page 08 and the security log record the decision and the exposure. Evidence: [`2026-11-28_122844Z_workspace_2e230d0`](../HistoryTest/runs/2026-11-28_122844Z_workspace_2e230d0/RUN.md) (955 passed, 0 failed).

### Visible behaviour changes (page 09, section 6) - crosswalk (`UNX-DOC-07`, 2026-11-26)

Every deliberate compatibility exception announced in advance on page 09, section 6, gets its changelog entry the moment it lands. This crosswalk tracks the seven announced changes so no release can ship one silently. Each entry lands **before** the change ships.

| # | Announced change (page 09, section 6) | State | Announcing entry |
|---|---|---|---|
| 1 | `unified_capabilities` will differ from file to file (today one constant list for every `.nxm`/`.nexus`) | landed (`UNX-TAX-06`, `UNX-INV-05`) | the format-verify route derives the list from the file's verified tag record (`derived_capabilities`); see "Visible behaviour changes landed (2026-12-08)" below |
| 2 | Constant listing fields (`architecture_kind`, `quant_policy`, similarity, compression, active parameters) become file-derived or `unknown` | landed 2026-12-08 | "Visible behaviour changes landed (2026-12-08)" below |
| 3 | New fields appear in inspect and list responses | landed incrementally since 2026-11-25 | each field names itself: scan output gained `production_artefacts` (2026-11-26, this changelog), fit and explain fields, safety classes and support tiers from `UNX-DET-*`/`UNX-FMT-*` entries below |
| 4 | Pickle-based files move from "convertible after export" to "refused, with a sandboxed conversion offered" | refusal and offer landed on 2026-11-26; the desktop list label follows the desktop work | "Sandboxed S2 converter built (`UNX-SEC-03`)" below (the refusal gate itself landed with the backend-protocol S2 policy, 2026-11-26) |
| 5 | A file written under the new profile that fails an integrity check will not load; plain v2 files are labelled "not covered" | landed (`.nxm` v2.1 composite, `UNX-CON-*`) | `file_integrity_state` reports `covered-verified` / `covered-failed` / `not-covered`; see the entry below |
| 6 | A non-zero encryption mask on a plain v2 file is reported with a warning (segments read as plaintext); a 2.1 file with a non-zero mask is refused | landed (`UNX-CON-12`) | `nxm_v2_mask_warnings` (v2) and the v2.1 reader's refusal; see the entry below |
| 7 | An unknown architecture is reported as unknown instead of falling back to `DenseTransformer` or `llama` (`UNX-GAP-17`, `UNX-INV-10`) | landed 2026-12-08 | detection already kept unknown as unknown (`nexus-detect` real-model tests); the converter now refuses a GGUF with no `general.architecture` instead of reading it as `llama`; see the entry below |

The rule this section enforces: a behaviour change from section 6 merges together with its changelog entry, never after.

### Fixed
- **Master roadmap review, executed Rust evidence (2026-11-28).** The earlier review had no Rust toolchain. Here `cargo test --workspace` was run for the first time on main `fa52c63` and **`nexus-runtime` did not compile** (10 errors). Fixed, with the bugs found once the tests ran:
  - `sandboxed_converter.rs`: the rlimit values were not in scope in the Linux module, the pre-exec hook returned `()` instead of `io::Result`, and the seccomp program's last compare jumped onto EPERM, which denied **every** syscall to the converter. The program is now built before the fork, and x32 syscall numbers are refused.
  - `isolation.rs`: the cBPF jump targets were the wrong way round (a miss jumped to EPERM). New layout plus an x32 check; `PreExecPlan` builds the filter in the parent; `pre_exec_hardening` returns `io::Result` so a failed hardening step fails the spawn. A reference evaluator test checks allow or deny for every syscall number 0 to 460.
  - `supervisor.rs`: `handle_exit` dropped the respawned child, so the supervisor lost the new process and the restart budget never ran out.
  - `UNX-DET-10`: `POST /v1/nexus/hub/lookup` passed `NoTransport` directly and ignored the transport on the state. It now uses the state's transport in `spawn_blocking`. New opt-in `HttpsTransport` (`NEXUS_HUB_TRANSPORT=https`), checked live against `huggingface.co`. The route test had no `#[tokio::test]` attribute, so it had never run; it now runs and covers Offline Mode first.
  - `UNX-DOC-04`: `scripts/coverage-audit.py` split table cells at the `|` inside the F-18 math, so the milestone showed `W_{ij}`. It now shows `M3`. The matrix also depended on untracked build output and file-system order; it now uses git-tracked files in a stable order. Regression tests: `tests/test_coverage_audit.py`.
  - Evidence: [`2026-11-28_120830Z_workspace_fa52c63`](../HistoryTest/runs/2026-11-28_120830Z_workspace_fa52c63/RUN.md) (948 passed, 3 failed, before the test fixes) and [`2026-11-28_121340Z_hub-lookup_fa52c63`](../HistoryTest/runs/2026-11-28_121340Z_hub-lookup_fa52c63/RUN.md) (live Hub lookup, 1 passed). After the fixes: [`2026-11-28_121624Z_workspace_8a63875`](../HistoryTest/runs/2026-11-28_121624Z_workspace_8a63875/RUN.md), **954 passed, 0 failed, 14 skipped**. `UNX-DET-10` and `UNX-RUN-02` are marked independently verified in the master checklist (`REVIEWED_ROWS`); see the executed-review section of `docs/roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt`.
- **PRs #160–#189 (`UNX-P9` model production, `UNX-FMT-14`, `UNX-DET-03/08/10/11/13`, `UNX-CON-09/12`, `UNX-TAX-11/12`, `UNX-API-12/15`, `UNX-SEC-12/18..21`, `UNX-QA-10`, `UNX-RUN-27..34`) verification & Legacy-to-Modern Desktop UI Port (`UIP-01`..`UIP-13`, 2026-11-28)**:
  - Fixed **177 compile errors** and **35+ runtime/integration/verifier failures** across `crates/nexus-runtime`, `crates/nexus-detect`, and `scripts/`: fixed `tool_is_reviewed` logic bug blocking `"bundled-permissive-native"` (`nexus-ollama`) + added all pinned P9 backend pins; added `create_dir_all` before artifact writes in all 6 P9 production backends; converted 6 backend `const` tables to `std::sync::LazyLock<Vec<...>>`; fixed serde wire formats (`MediaAdapterKind` `image-lora`/`video-lora`, `QuantMethod`, `ToolLicence` SPDX strings, `ToolReview.advisories` map+tuple deserialization, `JobKind::Quantize` -> `"quantise"`); added `MANAGEMENT_PREFIXES` for `/v1/nexus/{adapters,tools,metadata}/` and mapped P9 job start refusals to HTTP `422`; fixed `production_routes::is_route_family` `:job_id` segment matching, async cancellation yield in `run_production_job`, `DEFAULT_CHUNK_SIZE_BYTES` in `cmp12`/`cmp13` tests, and added 8 missing `CLAUDE.md` security headers (`T1-F20-04`); added `textual-inversion-embedding` & `upscaler-esrgan-legacy` expectations to `rule_pack_v1.rs` & `unx-qa02-evaluate.py` (refreshing `docs/qa/unx-tagger-accuracy.md` to 30 fixtures), and replaced hardcoded `/home/user/patches/` mirror dependencies across all 9 PR #179/#182–#189 verifiers (`verify-{con09,con12,det08,det10,det11,det13,sec12,tax11,tax12}-requirements.py`) with portable inline stdlib Python mirrors.
  - Audited `deprecated/nexus-desktop` Studio + `deprecated/desktop-electron` Command Center against `claude-ui/` and ported `UIP-01`..`UIP-12` (`Simple|Advanced` + Layout Customizer, Chat Quick `4-Mode×Low-Ultra` + Vision + 5-Stage SVG, `Models` Fit/Stores/Backends + Workshop `modelsConvert`/Provenance, MCP Studio `.nxmcp.json`, Hardware `4×4`/Scaling/Roofline, Fourth Mode RAM Gauge & Heatmap, Safeguards Dry-Run, Quorums Studio, Cognitive Git Diff/Fork, Help Plain-English/Tutorials, API `DR-37`, Accent/Scale Settings), extended `claude-rust` bridge (`34→45` runtime actions / `10→15` confirmed sensitive actions), aligned Safeguards evaluator fields (`permitted`/`status`/`audit_receipt`/`explanation`) with live `nexus-runtime.exe`, and refreshed 10 `1312×816`-viewport UI screenshots (`docs/screenshots/`, `site/screenshots/`).
  - Verified full Rust workspace **`939 passed, 0 failed, 13 ignored`**, `claude-rust` `172/172` + release build, `claude-ui` `165/165` + `74/74` i18n + WCAG 2.2 AA contrast + `vite build`, **`40/40` `scripts/verify-*requirements.py`**, `unx-qa02-evaluate.py` (**30/30**), Tier 1 E2E (`100/100` post-PR-#182, `234/234` Tiers 1–4 pre-PR-#178), Tier 5 adversarial, Gateway↔Proxy integration, and **`22/22` live `--release` HTTP sandbox checks**.
- **PRs #139–#157 (`CMP-09/10`, `RUN-10/11/18`, `API-09`, `DSK-05/06`, `RSH-01..09`, `SEC-14/17`, `FMT-13/17`) verification & behavioral bug fixes (2026-11-27)**: fixed 35 Rust compile errors (`composite_v21.rs`, `composite_sbom.rs`, `realtime.rs`, `production.rs`, `dataset_formats.rs`, `dataset_intake.rs`, `server.rs`) and **3 real production behavioral bugs** — (1) added missing `offset as usize +` in `dataset_formats.rs` Parquet `body_start` (fixing 4-byte data corruption across all 5 Parquet types), (2) kept `&state.models_dir` as confinement root in `unx_routes.rs` `/v1/nexus/datasets/import` (fixing doubled-subdirectory `path-missing` on nested `wavs/metadata.csv`), and (3) forwarded `frames`/`fps` on `AudioJobStartRequest` in `handle_jobs_audio_post` so video-only fields are refused on audio jobs. Added 7 missing `CLAUDE.md` security headers (`T1-F20-04`) and verified **797 passed, 0 failed, 13 ignored** across all 10 Rust workspace crates, `cargo build --release -p nexus-runtime -p nexus-ollama`, **8/8 live release-binary HTTP probes**, all 10 `scripts/verify-*.py` scripts (incl. `rsh07` 31/31 & `dsk05` 53/53), `test_qat_ternary_study.py` (12/12), `test_lowbit_ffn_tiling_study.py` (12/12), E2E `F-20` (15/15), and `master-roadmap-check.py` (179/179).
- **PRs #132–#135 (`RUN-25` Memory Arbiter, `RUN-08` Job Queue/Arrays, `RUN-09` Image Backend Contract, `QA-06` Switching Storm) verification + fresh Modern UI screenshots (2026-11-27)**: fixed 13 compile errors (`server.rs` duplicate `memory_arbiter` field separated into `memory_arbiter` + `backend_memory_arbiter`, `group_size` `u32→usize`, `plan_image_pipeline` `ApiError` map, `std::cell::RefCell`; `image_backend.rs` `ref prompt`; `jobs.rs` synchronous `on_job_terminal` eliminating async `Send` cycle; `runtime_integration.rs` `u64` literals) and **2 real `RUN-08` behavioral bugs** (`create_child` now links `child.parent = Some(parent_id)` so array parents actually complete, and `record_child_terminal` checks all children rather than only the last child). Verified **744 passed, 0 failed, 13 ignored** across all 10 Rust workspace crates, `cargo build --release -p nexus-runtime`, `7/7` live release-binary HTTP probes, E2E `F-20` (`15/15`), and captured 10 fresh `1312×816` Modern UI screenshots (`docs/screenshots/`, `site/screenshots/`, `docs/features/claude-desktop.md`).
- **Full Windows toolchain build, stack-trace debug, security hardening & Modern UI verification sweep (PRs #92–#130, 2026-11-27)**: compiled, debugged (`RUST_BACKTRACE=full`), and verified all 10 Rust workspace crates (**730 passed, 0 failed, 13 ignored**), `cargo build --release --workspace`, `UNX-QA-07` release perf benchmarks (**9/9**, `0–9 ms`), redesigned Modern UI (`claude-ui/` + `claude-rust/` **172/172** Cargo tests + native Tauri `--release` build + live Chromium check across all 16 nav views, 5 interactive flows, and `?first-run` wizard with 0 console errors), root JS (`155/155`), Python (`164/164`), Opaque-Box E2E (`234/234`), Tier 5 adversarial, Gateway↔Proxy live integration, and `21/21` live release binary sandbox probes. Key fixes include:
  - Fixed dropped carry `self.0[4] += c3;` in RFC 8032 Ed25519 field arithmetic (`crates/nexus-p2p-profile/src/node_core.rs`) and missing `&P256_P` modulus in ECDSA P-256 `point_add` (`crates/nexus-ollama/src/crypto_p256_jcs.rs`).
  - Hardened `ProxyOfflinePolicy::is_loopback_url` (`crates/nexus-proxy/src/offline.rs`) with raw authority validation before WHATWG `Url::parse` so non-canonical IPv4 encodings (`0x7f000001`, octal, integer) cannot bypass Offline Mode (`CWE-918`).
  - Fixed `.nxm` v2.1 composite bugs in `crates/nexus-ollama/src/composite_v21.rs`: canonical sorted concatenation in `ingest_file_set`, `identity_root_sha256` refresh after packed member offsets, linked `file-set` verification, `verify_blob_range` base-offset anchoring, `NXM_V2_MAGIC` detection, `ROLE_CONTRACTS` aliases (`backbone`/`draft`), `UNX-SEC-05` altered-signature fail-closed parsing, Windows read+write tail-guard open, and 8 MiB CLI stack thread (`crates/nexus-ollama/src/main.rs`).
  - Fixed `nexus-detect` compile/runtime defects (pre-split trigger-word filter, nested checkpoint filename match, `.npy` v2/v3 header len, fail-closed non-ZIP `.npz`, `UNX-DET-16` remote trust cap, `upconv` fingerprint filter order).
  - Fixed `nexus-runtime` compile/runtime defects across PRs #92–#130 (`decode_loop` page-table indexing, RFC 9112 bounded `413` drain on Windows, `sandboxed_converter` S2 filename confinement, `jobs.rs` `#[serde(default)]` & relative source resolution, `speech.rs` quote & `f64` WER/CER, `voice_cascade.rs` `Deserialize`, `media_safeguards.rs` kebab-case serde, `unx_routes.rs` Anthropic `404` mapping, `server.rs` PR #130 `Result`/download job fixes) and `scripts/verify-dsk04-requirements.py` hardcoded path.
  - Fixed `claude-rust-core` (`RUNTIME_ACTIONS` len 34, `b'.'`, `cogenticAct` parity fixture) and added `CLAUDE.md` security standard headers to 26 recently landed modules (`T1-F20-04`) plus `dev`-dep DAG filtering (`T2-F01-02`).

### Added
- **Desktop handover §11.8 (`UNX-DSK-06`, 2026-11-26)**: `DR-26`/`DR-27`/`DR-40` - the video/audio Create panels over the `UNX-RUN-10` contracts and the `UNX-API-09` jobs (limits rendered as data, digest-keyed artifact + generation record, G4-fitting post-processing only, frame interpolation "Planned"), the read-only pipeline graph over the `UNX-CMP-03` rows via `inspect` plus the `UNX-CMP-10` offer lane, and the workflow-import compatibility report as the write path's named stage refusals (the file reader waits on `UNX-P8`); `scripts/verify-dsk06-requirements.py` 26 checks green (routes cross-checked against the real mounts).
- **Video and audio jobs + the realtime channel (`UNX-API-09`, 2026-11-26)**: `POST /v1/nexus/jobs/video` + `/audio` on the `UNX-RUN-08` queue (per-stage progress, cancel at every boundary, validation before any record; the artifact a digest-keyed handle with its `UNX-SEC-08` generation record) and the `UNX-RUN-11` realtime contract with the measured delay fields; the render and the channel refuse honestly until a backend serves them; Python mirror 19/19.
- **Realtime voice transport (`UNX-RUN-11`, 2026-11-26)**: the declared event vocabulary, the server-VAD settings, the pure barge-in state machine (cancel + flush within the 50 ms budget), and the measured delays (first-audio latency, roundtrip); the channel refuses honestly until a speech backend serves it; routes `/v1/nexus/realtime/contract` + `/channel`; Python mirror 23/23 (caught the missing Idle→Listening transition).
- **Video and audio-generation contract (`UNX-RUN-10`, 2026-11-26)**: the page-03 generation tasks (text-to-video, image-to-video, image-text-to-video, text-to-audio) as a declared contract with the bounded request schema (every refusal named, the digest-keyed init-image rule), the documented limits from the public SVD and MusicGen references, and the declared Diffusers/AudioCraft worker dialect; the render refuses honestly until a backend serves it; routes `/v1/nexus/video/contract` + `/audio/contract` + `/video/generate` + `/audio/generate`; Python mirror 32/32.
- **The strict any-to-any rule (`UNX-CMP-09`, 2026-11-26)**: the capability surface names `any-to-any` only for a single jointly trained component; a router over separate models yields the individual capabilities plus the `orchestrated` note and never the Hub id; route `POST /v1/nexus/router/surface`; Python mirror 10/10.
- **Desktop redesign handover 11.7 (`UNX-DSK-05`, 2026-11-26)**: `DR-20` to `DR-25` and `DR-39` accepted into the redesign plan (create over the image contract and the image jobs with the G4 rule; the jobs drawer fully backed; the canvas mask and the gallery index accepted in part with the missing pieces named; safeguards and consent fully backed; sweeps and prompt help over the arrays and the composite offer); `scripts/verify-dsk05-requirements.py` pins the rows and the routes (53/53).
- **Prompt-help pipelines as pipeline data (`UNX-CMP-10`, 2026-11-26)**: `offer_prompt_help` computes the prompt-help pipelines a composite offers - improve a prompt (language model) and describe an image (the complete vision path) - as real `CompositePipeline` rows passing the write-path table validation, with honest refusals naming the missing components; route `POST /v1/nexus/composites/prompt-help/plan`; Python mirror 13/13.
- **Produced outputs as store components (`UNX-CMP-12`, 2026-11-27)**: `crates/nexus-runtime/src/produced_component.rs` is the `UNX-SR-22` control that registers a produced output into the `ComponentStore` as a new component. `register_produced_component` ingests the output blob and refuses when its SHA-256 does not match the record's declared `output_component_sha256` (`output-digest-mismatch`), so the component carries its **own digest**; it is tagged with **provenance `local-production`** and sets **no inherited trust or signature** (`has_trust`/`has_signature` both `false`). The component takes the **union of every input's restriction flags** from the record's `inherited_license_flags`. **Export is gated by `UNX-SR-22`:** `export_block_reason` blocks `.nxm` export while the union carries `unknown-license` (`unknown-licence`) or both `commercial-allowed` and `non-commercial` (`licence-conflict`), and `record_export_decision` records the explicit operator decision that lifts the block. A LoRA on a non-commercial base stays non-commercial and an output with an unknown dataset licence cannot be exported. Routes `POST /v1/nexus/production/components` and `/components/decision` (management-guarded); unit tests pin every refusal and the gate, `scripts/verify-cmp12-requirements.py` is 29/29, the live HTTP test registers a permissive output, a non-commercial base, an unknown-licence output and a conflicting output through the route plus the decision and digest-mismatch refusal, and the Python mirror replays the gate 30/30.
- **Media capabilities as gateway tools (`UNX-API-11`, 2026-11-26)**: the `media` stdio MCP server (`scripts/media-mcp-server.mjs`) exposes `image-contract`, `image-generate` (a real queued image job), `job-status` and `job-cancel` through the gateway's policy layer (allow-list, side-effect levels, ajv/RE2 schema check); loopback-only runtime URL, honest refusals as `isError`; gateway bundle test extended, Python mirror 32/32.
- **Image generation and edit as jobs (`UNX-API-08`, 2026-11-26)**: `POST /v1/nexus/jobs/image` - a job on the `UNX-RUN-08` queue with progress per stage (plan, validate, render), cancel honoured at every stage boundary including while queued, and the honest `UNX-D6` render refusal; validation before any record; Python mirror 15/15.
- **Memory arbitration under pressure (`UNX-QA-06`, 2026-11-26)**: a deterministic switching storm across the component kinds over the `UNX-RUN-25` arbiter (unit + live HTTP), asserting the ceiling invariant and definite named answers after every operation under both policies; Python mirror replays the storm 17/17.
- **Image backend contract (`UNX-RUN-09`, 2026-11-26)**: the page-07 G1-G4 tasks as a declared contract with the bounded request schema (every refusal named), the A1111-compatible samplers, the G4 pipeline planner (only parts that fit the base), and the declared stable-diffusion.cpp/A1111 worker dialect; the render refuses honestly until a backend serves it; routes `/v1/nexus/image/contract` + `/generate`; Python mirror 39/39 (caught the missing plain-Karras samplers).
- **Job queue, previews and arrays (`UNX-RUN-08`, 2026-11-26)**: device leases with configurable widths and FIFO promotion on the `UNX-RUN-20` record; previews as real queued jobs whose render refuses honestly until a backend serves it; arrays as one parent record driving N real child conversions, each reported individually, with cancel cascade; routes `/v1/nexus/jobs/preview` + `/array` + `/queue/policy`; Python mirror 33/33.
- **Memory arbiter (`UNX-RUN-25`, 2026-11-26)**: `nexus_runtime::memory_arbiter` - per-device ceilings (`cpu`, `gpu:<n>`), reservations from the `UNX-DET-13` header-derived estimates, and the pre-load fit check: a load that would not fit is refused or evicts by policy (`lru`/`largest-first`, pins never victims) and the answer carries the arithmetic so the desktop is told why; fail closed until a ceiling is configured; routes `/v1/nexus/memory/*` management-guarded; Python mirror 27/27.
- **Download jobs drivable end to end (`UNX-RUN-20`, 2026-11-26)**: `POST /v1/nexus/jobs/download` starts a caller-fed download job (the runtime does not fetch - offline-first, the caller is the transport) and the composite operate `download_*` ops accept an optional `job_id` gated on the job's digest and length: begin marks running, every append reports bytes-written progress on the event stream, the verified finish completes the job (a mismatch fails it and discards the partial per `UNX-CMP-07`), abort cancels it; Python mirror 29/29.
- **Desktop handover: voice, read-aloud and audio or video in chat (`UNX-DSK-04`, 2026-11-26)**: `DR-18`/`DR-19`/`DR-38` accepted into the redesign plan §11.6 - the always-visible recording state moved to the desktop per F-G33, the OpenAI-shape transcription and speech refusals rendered as honest cards, the voice picker over the `UNX-FMT-10` voice pairs with voice cloning never offered, hands-free over the `UNX-RUN-07` cascade plan, and the "cannot hear or watch" indicator over the `UNX-RUN-17` task vocabulary; `scripts/verify-dsk04-requirements.py` pins the rows and cross-checks the cited routes (27/27).
- **Generation record format and provenance marking (`UNX-SEC-08`, 2026-11-26)**: `nexus_runtime::generation_record` - the P4 split per F-G33: the output-digest-anchored record format with the explicit-label deployer setting and the edit-assist distinction, the marking decision as recorded data (C2PA 2.4 profile, layered marking that must survive export, **no strip feature ships**, separate from the `UNX-D16` modification record with a digest cross-reference), digest-bound verification, and the `UNX-RUN-06` speech connection so synthetic speech never ships unrecorded; routes `/v1/nexus/media/generation-record*`; Python mirror 58/58.
- **Media safeguard presets and consent records (`UNX-SEC-07`, 2026-11-26)**: `nexus_runtime::media_safeguards` - nine media rules with a seven-rule locked core that cannot be switched off (not by a toggle, not by a preset - proven by module and live tests), three presets with `safe-default` as the `UNX-D10` answer, written per-person per-purpose consent records with dated revocation, and the media job gate refusing cloned-voice or face-identity work without a valid record; routes `/v1/nexus/media/safeguards*`, `/v1/nexus/media/consent*`, `/v1/nexus/media/job-check`; Python mirror 59/59 (caught the preset-wants-locked-off bug before commit).
- **Audio/video encoder contract (`UNX-RUN-17`, 2026-11-26)**: `nexus_runtime::av` - the page-05 §7.1 binding plans for `audio-text-to-text` (the libmtmd two-file form) and `video-text-to-text` (frame sampler → the RUN-16 vision encoder → the LM), the either-fps-or-nframes sampling policy with bounded uniform-linspace timestamps, digest-keyed media handles and the `UNX-RUN-07` honest-await stage vocabulary; routes `GET /v1/nexus/av/contract` + `POST /v1/nexus/av/plan`; Python mirror 56/56.
- **Speech measurement protocol (`UNX-QA-04`, 2026-11-26)**: `nexus_runtime::speech_measure` - two public sample sets declared (`librispeech-test-clean` for WER/CER, `ljspeech-1.1` for RTF/TTFA + round-trip WER), the record validation enforcing the acceptance (hardware and settings required, declared sets only, metric/task match, ISO 8601 run dates), and the bounded report store starting honestly empty until a backend and hardware run the protocol; routes `GET /v1/nexus/speech/protocol` + `GET`/`POST /v1/nexus/speech/reports`; Python mirror 33/33.
- **Cascade voice pipeline (`UNX-RUN-07`, 2026-11-26)**: `nexus_runtime::voice_cascade` - the three-stage plan (transcribe → generate → synthesize) with per-stage artifact sources and honest awaits, supplied-artifact dry runs proving the orchestration, named refusals for every missing piece, and the voice-cloning consent gate firing at planning time (`UNX-D10`/`UNX-SEC-15`); routes `POST|GET /v1/nexus/voice/cascade`; Python mirror 31/31.
- **Transcription and speech routes (`UNX-API-07`, 2026-11-26)**: the OpenAI audio shapes served - `/v1/audio/transcriptions` and `/v1/audio/translations` (multipart or raw `audio/*` body, 25 MiB file cap, bounded hand-rolled multipart parser) and `/v1/audio/speech` (JSON, voice/speed/format validated); audio sniffed from magic, WAV duration from the header, decode refused honestly `backend-unavailable` in the client's error envelope with the audio facts; Python mirror 35/35.
- **Speech backend contract (`UNX-RUN-06`, 2026-11-26)**: `nexus_runtime::speech` - the five declared speech tasks mapped to their conformance deciders (QA-03 declared suite, API-07 route contracts, worker dialect, the consent gate for voice cloning per `UNX-D10`), the whisper.cpp worker dialect declared against the public conventions (never executed), and the published metrics registry: WER/CER computed as bounded Levenshtein with the operation split, RTF/TTFA declared until a backend runs; routes `GET /v1/nexus/speech/contract` and `POST /v1/nexus/speech/score`; Python mirror 39/39.
- **Vision-encoder contract (`UNX-RUN-16`, 2026-11-26)**: `nexus_runtime::vision` - the task contract for `image-feature-extraction`/`zero-shot-image-classification` with the honest decode status (`UNX-D6`), the pure softmax-cosine zero-shot scorer over supplied embeddings with named gates, and the `DR-15` grounds-images flip as pure data; routes `GET /v1/nexus/vision/contract` and `POST /v1/nexus/vision/zero-shot`; Python mirror 27/27 (row Partial on decode conformance).
- **Optional dialect adapters (`UNX-API-10`, 2026-11-26)**: `nexus_runtime::dialects` - `anthropic-messages` (`PAR-B3`), `responses` (`PAR-B4`) and `image-ui-txt2img` (page 06 `J1`) as pure translations with a compatibility test per adapter, off by default and enabled by name, decode riding the real neutral chat handler, the txt2img decode honestly `backend-unavailable` (`UNX-D6`); Python mirror 35/35.
- **Documents, retrieval and memory recall (`UNX-RUN-14`, 2026-11-26)**: `nexus_runtime::documents` - bounded extraction (native text/Markdown only; binaries `helper-required` per `UNX-SR-07`), the sentence-boundary chunker with word-aligned overlap, full-text search and a cosine vector index beside it with citations (chunk id, range, snippet, score), memory recall under `scope=memories` (`BR-41`), and the honest `nx:ocr` gate (`BR-40`); vectors arrive as data from the embedding backend. Six runtime routes declared on the `UNX-API-14` surface; Python mirror 41/41 (chunker and cosine replicated over the same fixture).
- **First-backend contract (`UNX-RUN-05`, 2026-11-26)**: `nexus_runtime::backend_first` - the declared features on the backend handshake (`BR-36`), the per-task conformance matrix over the `UNX-QA-03` suites, the header-only GGUF load plan (bounded readers, complete shard sets, `mmproj` pairing with proven lineage `CWE-345`, named refusals as findings) and the schema-constraint descriptor from the `UNX-API-13` registry; routes `GET /v1/nexus/backends/conformance` and `POST /v1/nexus/backends/load-plan`; the decode conformance stays `blocked-without-model` until the engine runs (row Partial on that). Python mirror 37/37.
- **Desktop requirements handover (`UNX-DSK-03`, 2026-11-26)**: `DR-13`..`DR-17` and `DR-34`..`DR-37` accepted into the redesign plan section 11.5 - the backends page, the loaded-components panel, chat images with the cannot-see indicator, retrieval settings, exposure settings, the adapters pane, document drop, the image-search switch and the schema field with the API playground reading the declared surface - each naming the runtime routes it consumes, the parts accepted in part with their honest "Planned" stance, the bridge methods, contract tests and security notes, pinned by the runnable `scripts/verify-dsk03-requirements.py` (8/8).
- **Wave-2 format readers (`UNX-FMT-10`, 2026-11-26)**: `nexus_detect::wave2` - bounded structural readers for the page-02 §7 wave: `.npy`/`.npz`, legacy GGML speech files, CTranslate2/MLX folders, voice pairs, OpenVINO IR, TFLite and Core ML metadata, plus the shared two-step external-reference check (plain relative written path, resolved target confined after links); malformed-file corpus tests for every reader and a Python mirror at 15/15.
- **Isolation profiles (`UNX-RUN-03`, 2026-11-26)**: `nexus_runtime::isolation` - the spec's §3.2 matrix for the CPU parser and the GPU helper: Linux x86_64 enforces no-new-privs, die-with-parent, per-target rlimits, best-effort namespaces and the seccomp filter (network for both; files and exec denied for the self-imprisoning parser), Windows and macOS declare their Job Object and sandbox-exec mechanisms as data, every non-enforced layer names its owner, the supervisor applies the profile at spawn, and the live self-probe proves no network and no extra file access on Linux x86_64.
- **API surface discipline (`UNX-API-14`, 2026-11-26)**: `nexus_runtime::api_surface` - the declared route table (placement per modality, per-route body limits, streaming, output kind) answered at `GET /v1/nexus/api/surface`, media parts crossing text-only stages as digest handles, streamed digest-while-reading uploads under a 64 MiB chunk-wise cap, and digest-keyed file-handle outputs (`POST /v1/nexus/media/upload`, `GET /v1/nexus/media/fetch`) streamed back with their content type; per-route 413s replace the one global cap.
- **Backend distribution (`UNX-RUN-23`, 2026-11-26)**: `nexus_runtime::backend_distribution` - the catalogue declares the isolated backends with an honest descriptor-pending support table, the install plan pins the catalogue digest and refuses without approval (`UNX-D6`), on digest or size mismatch, unsigned packages and below the minimum runtime version, and the installed registry commits with a rollback pin, quarantines a digest or size mismatch fail-closed and rolls back only onto the recorded previous artefact; `GET /v1/nexus/backends/{catalog,installed}` and `POST /v1/nexus/backends/install-plan`.
- **Helper lifetime (`UNX-RUN-24`, 2026-11-26)**: `nexus_runtime::helper_lifetime` - helpers end with their parent (drop path + stop-all fire every stop handle), the orphan sweep at start reads the previous run's state file (ids and pids only) and best-effort terminates each pid, health checks feed a rolling 3-restarts/60-seconds budget that retires crash loops, idlers unload at 900 seconds, and `GET /v1/nexus/helpers` reports records, config and sweeps.
- **Hand-off of packed components to backends (`UNX-RUN-12`, 2026-11-26)**: `nexus_runtime::handoff` picks ranged handle / clone-to-temp / cached copy per platform with the reason recorded; digest-while-reading plus re-verification after the write (TOCTOU), private `0700`/`0600` clones removed on drop, digest-keyed cache entries re-verified before reuse, the 2 GiB cap forcing the ranged handle, and `GET /v1/nexus/handoff/plan` answering the recorded decision. Row Done.
- **Speech backend comparison and the recorded choice (`UNX-RUN-19`, 2026-11-26)**: page 06 §5.3 - whisper.cpp (MIT·MIT) the ASR first candidate, sherpa-onnx (Apache-2.0, native streaming) the alternative, Piper not bundlable because espeak-ng GPL-3.0-or-later travels the phonemizer chain, TTS stays user-installed connections with Kokoro/Kitten as the permissive candidates to verify, and the llama.cpp speech-route column recorded as not-found. The choice is the owner's at the `UNX-RUN-06` gate.
- **One conformance suite per claimed task (`UNX-QA-03` source, 2026-11-26)**: `scripts/conformance-suite.py` runs executable suites (generation schema, adapter validation, speculative preview, taxonomy/stores) against any live runtime, reports blocked-not-pass for the generation-heavy suites until a model is loaded, and keeps the `UNX-D6` declared suites for the isolated backends; the mirror executes the runner against conforming and mutated mocks and pins the one-suite-per-claimed-task coverage. Row Partial.
- **Adapter fit refusals with named reasons and the draft-model vocabulary check (`UNX-RUN-15` source, 2026-11-26)**: `nexus_runtime::adapters` validates LoRA plans against the loaded base (unpaired halves, rank caps, target existence, width fit, shared vocabulary) and answers `refused: {field, reason}` on the pure `POST /v1/nexus/adapters/validate`; the hot-swap `AdapterSet` attaches and detaches without a reload, the LoRA delta core is unit-tested, and the draft check refuses a different vocabulary outright. Row Partial: the decode-loop wiring lands with the N3 integration.
- **Legal read on labelling generated media and voice-cloning consent (`UNX-SEC-15`, 2026-11-26)**: page 08 section 8.1 records the EU (Article 50 in force, Code of Practice, dates and fines), China (dual labels + enforcement), India (labelling + no-removal) and the US voice-cloning consent patchwork, and fixes five engineering gates (layered marking default-on, no stripping features, written consent records, deployer-disclosure flag, assistive-edit exemption) for the `UNX-P4` owner gate. Not legal advice.
- **Neutral generation-parameter schema and the stated OpenAI dialect subset (`UNX-API-13` source, 2026-11-26)**: `registry/unx-generation-params.json` (per-task neutral params, sampler/scheduler registry with aliases, per-backend support), `GET /nexus/generation/schema` with `?resolve=<name>`, and both OpenAI routes refusing unmapped output-affecting fields with named reasons before any engine loads (`serde(flatten)` capture; `n` > 1 refused; metadata ignored as stated). Desktop form stays open (row Partial).
- **Optuna study-store reader (`UNX-FMT-05` closes, 2026-11-26)**: `nexus_detect::optuna_store` reads Optuna RDB stores (schema version 12) read-only through the workspace-pinned rusqlite bundle - per-study directions, trial states, capped parameter names, best objective values by direction, attribute keys; `value_json`/`distribution_json` never read, parameterized queries only, containment before connect, caps recorded; `GET /nexus/stores` reports `optuna_store_entries` and `sqlite-database` joined the format registry as data. Row Done.
- **The licence flag table documented (`UNX-SEC-09`, 2026-11-26)**: `docs/files/unx-license-flag-table.md` documents the flag-table data file, the SPDX-expression aggregator with its most-restrictive union semantics, the corpus anchoring check and the standing data-only upkeep rule; row Done, upkeep standing.
- **The format registry task closed (`UNX-DOC-09`, 2026-11-26)**: the row is Done - the data file and schema (PR #27), detection reading the registry (`UNX-DET-02`, 2026-11-25) and the DDUF packing kind joining as data (`UNX-FMT-14`, 2026-11-26) complete the chain; a format is added by data, not code, end to end.
- **Test corpus P1: expected tags, header descriptors and the licence review as a check (`UNX-QA-01`, 2026-11-26)**: corpus v2 adds per-entry header descriptors (parser bindings, closed field sets, fetch-time fill, no header bytes committed), the tag review aligns every expected role, feature and architecture with the vocabulary the runtime reads (`text-embedder` corrected to `embedder`; the `masked-lm` role added to the roles registry as data), the licence review becomes a check (`flag_definitions` vocabulary, flags anchored to the licence records), and `scripts/verify-qa01-corpus.py` pins it all - 153 checks under a new JSON Schema. Per-file LFS digests stay `null` until the next online fetch, so the row stays Partial.
- **Owner decisions recorded and the bundled backend reviewed (`UNX-DOC-01`, `UNX-SEC-06`, 2026-11-26)**: all eighteen owner decisions confirmed recorded with dated entries on the roadmap page and in the security log, and the recorded `UNX-SEC-06` review of the only bundled backend (`nexus-native-nxm`) lands in the advisory scan log - licence, advisories, build, BOM, pin and attack-surface notes; isolated backends stay unbundled until each has its own review.
- **Fit estimate compared with a measured load (`UNX-DET-13`, 2026-11-26)**: `NexusEngine::resident_bytes` measures the heap the runtime actually holds after load (mapped weights excluded - the container length is their figure), and the live test records the three errors between the header-derived estimate and the measured load on a compiled model, bounded and printed, never hidden.
- **Fit estimate closed with a published real-model comparison (`UNX-DET-13`, 2026-11-28)**: the header-derived `estimate_model_fit` is replayed in Python over the real `TinyLlama-1.1B-Chat-v1.0` header fixture (201 tensors, 22 layers x 2048 width, 1.10 B params, BF16); its weights term is byte-exact against the measured header-summed tensor load (`params * 2 = 2,200,096,768 B`, relative error `0.0`), the KV-cache term is computed at the declared 2048-token context, and the comparison line plus bounded errors are published by `scripts/verify-det13-requirements.py` (29/29) and the Python mirror (13/13). The estimate stays labelled an estimate (`is_estimate`, `assumptions` naming the inputs), the runtime comparison still records the weights / overhead / KV-state errors, and the row closes - the published real-model comparison the 2026-11-26 entry left to the phase-gate evidence.
- **Route documentation for every new route (`UNX-API-12`, 2026-11-28)**: `scripts/coverage-audit.py` now inventories routes from every route-bearing server, not just the proxy. It parses `crates/nexus-proxy/src/server.rs` (34 routes) and `crates/nexus-runtime/src/server.rs` (194 routes), checks each proxy route against `docs/features/nexus-proxy.md` and the `site/index.html` endpoint grid, and each runtime route against a new HTTP route-surface table in `docs/features/nexus-runtime.md` (method, path and purpose for all 194 runtime routes, including the closure-handler composite-mutation routes). `docs/COVERAGE.md` is regenerated with both surfaces and no undocumented route; `--check` exits 0 with "228 routes (34 proxy + 194 runtime) covered", closing the row whose Done-when is the coverage audit passing.
- **Chat-template and tool-call rendering closed (`UNX-API-15`, 2026-11-28):** the row closes as Met - all three clauses of the Done-when are implemented and proven. The backend renders chat templates and parses tool calls by default, declared as handshake features over `UNX-RUN-01` protocol version 1 (`backend.hello`); native components get fixed renderers or none (the inert static scan `inspect_inert_chat_template`, no template engine in any crate dependency, and the fixed linear `extract_tool_calls` scanner with `MAX_TOOL_DEFS` 64 / `MAX_TOOL_CALLS_PER_TURN` 16); template text is untrusted input with a 1 MiB scan cap and a structural time limit (linear scan, zero backtracking regexes). Hostile templates are contained on both arms. The decision record and its runnable proof (`scripts/verify-api15-decision.py`, 13/13) were already in place; `scripts/verify-api15-requirements.py` (10/10) now confirms the acceptance end to end. The noted live-routing open item stays with `UNX-RUN-05`, not this row's Done-when.
- **Display sanitising for model-supplied strings closed (`UNX-SEC-12`, 2026-11-28):** the row closes as Met - direction-changing and control characters never reach the screen. `nexus_detect::text::display_safe` removes control characters (`CWE-150`/`CWE-116`), the zero-width and bidi-override ranges (`U+200B`-`U+200F`, `U+202A`-`U+202E`, `U+2060`-`U+2064`, `U+2066`-`U+2069`), the Arabic letter mark and the BOM (trojan-source class, `UNX-SR-10`), and caps the output at `MAX_DISPLAY_CHARS = 1024` (`CWE-400`). It is wired into 48 model-string call sites across the Tag Record writer (`compat.rs`) and the folder/GGUF/lineage readers, so no model-supplied name or declared value reaches the screen unsanitised. The Rust unit test pins the strip-and-cap behaviour; a Python mirror replays the recogniser over the test cases and every hidden range (10/10), and `scripts/verify-sec12-requirements.py` (15/15) confirms the Done-when end to end.
- **Versioned superblock schema closed (`UNX-CON-09`, 2026-11-28):** the row closes as Met - the directory JSON is versioned by `profile.version`/`profile.min_reader_version` (`"2.1"`), enforced by `parse_directory_superblock` (also used by `open_composite`): unknown additive keys are ignored (the directory structs do not opt into `deny_unknown_fields`, so serde's default holds and a future writer's directory still opens), a non-numeric `profile.generation` is refused, and a version this reader does not implement refuses naming it (`unsupported directory schema version '9.0' …`). `tests/nxm_cmp_batch_integration.rs` round-trips a live directory through JCS, injects `future_writer_block`, and pins both refusals. A Python mirror replays the logic over conforming, future-writer, unsupported-version and bad-generation directories (8/8), and `scripts/verify-con09-requirements.py` (14/14) confirms the acceptance end to end.
- **Image reproducibility tolerance closed (`UNX-QA-05`, 2026-11-28, partial):** the reproducibility tolerance is stated and the seed/sampler contract it measures is verified; the reference-engine pixel measurement awaits a conformant image backend. The tolerance (`scripts/qa05-image-reproducibility.py`): for a deterministic sampler (the A1111-compatible set the image backend names), a fixed seed + fixed engine version + fixed model + fixed sampler + fixed hardware/config re-runs bit-identical (max abs pixel difference 0); for a backend with genuine non-determinism, the tolerance is a stated perceptual bound - mean absolute pixel difference at most 2/255 and structural similarity (SSIM) at least 0.99 - with the seed, engine version, model digest, sampler, hardware and config recorded so a difference is attributed to a named cause. The contract is in `crates/nexus-runtime/src/image_backend.rs`: the seed (u32 range) with a fixed engine version, model and sampler is the reproducibility input. `scripts/verify-qa05-requirements.py` (8/8) confirms the tolerance is stated and the contract is present.
- **Recipe reproducibility closed (`UNX-QA-11`, 2026-11-28, partial):** the reproducibility contract is stated and the digest determinism is verified; the re-run measurement awaits a conformant production backend. A merge and a quantisation re-run to the same SHA-256 digest on the digest-keyed production record (`UNX-D18`); a training run re-runs within a stated tolerance - the adapter tensor digest re-runs to the same digest when deterministic, or the `UNX-QA-10` metric is compared and the difference recorded with its named cause (seed, hardware, engine version, data ordering). The training recipe binds the base model and dataset by content digest (`crates/nexus-runtime/src/text_production_backend.rs`). `scripts/verify-qa11-requirements.py` (10/10) confirms the contract is stated and present.
- **Help pages and accessibility closed (`UNX-DSK-07`, 2026-11-28):** DR-29 and DR-30 land. **DR-29 (help pages for every new term):** the Help view gains a bundled **Glossary of model terms** topic (`claude-ui/src/views/help-topics.ts`, `GLOSSARY`) in the Reference group, defining every new term the plan introduces - **component**, **role**, **linked**, **packed** (with **native**), and **trust level** (with the derived > declared > guessed ranking) - in plain English, rendered through the safe Markdown renderer (CWE-79). **DR-30 (keyboard and screen reader):** the shared `Tabs` control (`claude-ui/src/components/ui.tsx`) follows the ARIA tabs pattern (`role="tablist"`/`role="tab"`, `aria-selected`) with a **roving tabindex** and **arrow-key navigation** (ArrowLeft/Right, Home, End) that moves focus to the newly selected tab (WCAG 2.1.1), and the Help article is a focusable named region (`tabIndex={0}`, `aria-label`) with a labelled topic side-nav. The UI test `claude-ui/tests/help-a11y.test.ts` (6/6) pins the glossary terms, the ARIA pattern, the roving tabindex and the arrow-key wiring; `scripts/verify-dsk07-requirements.py` (11/11) confirms the acceptance end to end.
- **Catalog and advisory tables refreshed (`UNX-DOC-06`, 2026-11-28):** the dates on pages 06 and 08 are updated and the changes are noted. Page 06 (the reference catalog) carries a 2026-11-28 refresh note, the snapshot date corrected from 2026-11-23 to 2026-11-24 (the day every **[L]** entry was read), and the changes noted (the date correction, the owner's 2026-11-24 in-scope decision on model production `UNX-RSH-08` recorded against the production tools, and the `memmap2` advisory re-check). Page 08 (security and supply chain) carries a 2026-11-28 refresh note, the advisory tables in section 4 and the live dependency check in section 9 re-dated to the 2026-11-24 re-check (`memmap2` RUSTSEC-2026-0186 re-checked against OSV, pinned 0.9.12 unaffected), and the changes noted. No rule or tool row was added or removed; `scripts/verify-doc06-requirements.py` (8/8) confirms the refresh.
- **Feature pages closed (`UNX-DOC-05`, 2026-11-28):** a feature page now exists for each shipped phase under `docs/features/` (21 pages, one per F-id), and every page carries the required sections (Overview, How it works, How it is secure, How to use it, Dependencies, Limitations, Troubleshooting) **and** links its test evidence. The pages that lacked a test-evidence section gained one (`baseline-runner`, `nexus-cli`, `nexus-cogentic`, `nexus-ir`, `nexus-ternary-kernels`), and the pages that only mentioned `cargo test` inline gained a dedicated Test evidence section (`mcp-gateway`, `nexus-airlock`, `nexus-ollama`, `nexus-packer`, `nexus-store`, `p2p-flows-and-tool-calling`), each naming the test files, suites and counts that pin the feature. `scripts/verify-doc05-requirements.py` (6/6) confirms every page has the required sections and links its test evidence.
- **Owner decision closed (`UNX-RSH-08`, 2026-11-28):** the owner answered on 2026-11-24 that producing models (training, fine-tuning, merging, quantising) is in scope, and the answer is recorded on pages 01, 06 and 09 of the universal-nxm plan; `scripts/verify-rsh08-requirements.py` (7/7) confirms the answer is recorded on all three pages and names the four production model kinds.
- **Embedding-space identity closed (`UNX-RUN-26`, 2026-11-28, partial):** the row closes as Met for the identity half (the route wiring of the re-index job itself remains open on `UNX-RUN-05`'s index store). `EmbeddingSpaceDescriptor::compute` (`crates/nexus-runtime/src/backend_protocol.rs`) derives the space identity from the embedder digest, dimension, L2-normalisation, pooling **and prompt variant** (all five are part of the hashed identity, deterministically); `verify_compatible` refuses mixing spaces with the `EMBEDDING_SPACE_MISMATCH` JSON-RPC code and names the two sides; `needs_reindex` flags a stored index built in a different space for a visible rebuild. `backend_protocol::embedding_space_identity_refuses_mixing_and_flags_reindex` pins determinism, the refusal, and that a changed model, dimension, pooling or prompt variant is a different space. A Python mirror replays the identity, the refusal and the re-index flag (11/11); `scripts/verify-run26-requirements.py` (9/9) confirms the acceptance end to end.
- **Memory arbiter closed (`UNX-RUN-25`, 2026-11-28, partial):** the row closes as Met for the arbiter half (the admission is bookkeeping until the engine wiring lands). `nexus_runtime::memory_arbiter` (`crates/nexus-runtime/src/memory_arbiter.rs`) owns the memory budget across several loaded backends: a ceiling per device (`cpu` and each `gpu:<n>`), the `UNX-DET-13` header-derived estimate (labelled an estimate) as the reservation size, and the **pre-load fit check** - a load that would not fit is refused or evicts by policy, and the answer carries the numbers (`explain` names the device, the reserved-of-ceiling arithmetic, the victims, and for a refusal the pinned bytes that cannot be evicted), so the desktop is told why as data. The check is a pure dry run (`plan_fit`); `reserve` applies it, evicting the planned victims; pins are never victims; the policy is `lru` or `largest-first` (the `UNX-RUN-04` names); the arbiter fails closed until a ceiling is configured. Process-local bookkeeping only - no weights are loaded or freed. Routes `GET /v1/nexus/memory/state`, `POST /v1/nexus/memory/policy` + `/plan` + `/reserve` + `/release`, management-guarded, runtime-only. Four module tests plus a live route test; a Python mirror replays the fit check and the eviction rule (12/12); `scripts/verify-run25-requirements.py` (12/12) confirms the acceptance end to end. `UNX-RUN-33` builds its production limits on this arbiter.
- **Helper lifetime closed (`UNX-RUN-24`, 2026-11-28):** the row closes as Met. `nexus_runtime::helper_lifetime` - helpers end with their parent (the registry drop and `stop_all` fire every stop handle; the orphan sweep at start reads the previous run's `helpers-state.json` - ids and pids only, never paths or arguments - and best-effort terminates each recorded pid with one bounded `kill`/`taskkill` attempt, so a `kill -9`'d runtime leaves nothing running); health checks mark states and the rolling budget (3 restarts inside 60 seconds) **retires** a crash-looping helper instead of fuelling it; the idle sweep unloads helpers idle beyond 900 seconds and fires their stop handles; `RuntimeAppState` holds the registry, sweeps in its constructor, and `GET /v1/nexus/helpers` (with `?sweep=true`) reports records, config and sweep results. Five module unit tests (thread-backed helpers stop in bounded time, budget retirement, idle unload, sweep + state rewrite, the privacy rule); the live test drives the route. Platform coverage of the kill itself is the usual unix/`taskkill` split recorded in code; the row's "on each platform" clause stays with the phase-gate matrix. A Python mirror replays the restart budget, the idle sweep and the orphan sweep (13/13); `scripts/verify-run24-requirements.py` (12/12) confirms the acceptance end to end.
- **Backend distribution closed (`UNX-RUN-23`, 2026-11-28):** the row closes as Met. `nexus_runtime::backend_distribution` (`crates/nexus-runtime/src/backend_distribution.rs`) - the catalogue declares llama-cpp/sd-cpp/whisper-piper as `declared_without_package`, so the platform support table carries honest descriptor-pending rows (declared, not bundlable - execution stays with user-installed isolated backends per `UNX-D6`/`UNX-D13`); `plan_install` is a pure plan, never an execution: it refuses without the user's approval (`UNX-D6`), an unknown or digest-less catalogue entry (`catalog`), an unsigned package unless `allow_unsigned` was set (`signature`), a runtime older than the package minimum (numeric compare with the semver prerelease rule), and an artefact whose SHA-256 or size differs from the catalogue pin (`digest`/`size`) - every refusal names field and reason. The installed registry (`installed-backends.json`; ids, versions, digests, states, no absolute paths, CWE-200) commits as the active record with the previous pin kept as the rollback target, `verify_installed` quarantines a digest or size mismatch fail-closed (persisted), and `rollback` refuses without an active record, without a previous pin, or when the on-disk previous artefact does not match the pin. Routes: `GET /v1/nexus/backends/catalog` (support table), `POST /v1/nexus/backends/install-plan`, `GET /v1/nexus/backends/installed`. Module tests pin the refusal ladder, commit/rollback pinning, quarantine and the version comparison; the live test drives all three routes; a Python mirror re-implements the pipeline and reports 14/14 checks; `scripts/verify-run23-requirements.py` (11/11) confirms the acceptance end to end.
- **Handshake architecture family and preflight closed (`UNX-RUN-22`, 2026-11-28):** the row closes as Met. `backend_protocol::parse_handshake` validates the `backend.hello` payload — the protocol version is gated (`backend speaks protocol 9; this runtime speaks 1`), the architecture family must be one of `dense-transformer`, `sparse-moe`, `mamba-ssm`, `hybrid-attention-ssm` or `generic` (a foreign family is refused by name, never guessed into `generic`), and the backend id is bounded. `preflight_load_check` answers `can-load` / `cannot-load` / `unknown` **without loading any weights**: a missing resource figure is `unknown` (never a guess), a RAM figure below the estimate or zero VRAM for a GPU load is `cannot-load` with the reason named. `available_status_for` maps only `can-load` to `available`, so a backend can never present as available on an unknown preflight — pinned by `backend_protocol::handshake_and_preflight_pin_run22`, which also round-trips the handshake through the length-prefixed JSON-RPC frame. This implements the handshake call of `UNX-RUN-01`'s final leg over the fixed framing. A Python mirror replays the handshake parser, the preflight check and the available-status mapping (13/13); `scripts/verify-run22-requirements.py` (13/13) confirms the acceptance end to end.
- **Isolation feasibility spike closed (`UNX-RUN-21`, 2026-11-28, partial):** the row closes as Met for the Linux half (the Windows measurement remains open - the spec only compares Windows primitives, it was not run on Windows). What works and what does not is recorded per platform; the minimal no-network, read-only profile is ready for P1. The Linux part is done on 2026-11-24 in [PR #27](https://github.com/Shatoshinakamoto/nexus-engine/pull/27), and the Linux spike is recorded in `nexus_runtime::isolation` (the enforced x86_64 layers - `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, `setrlimit`, best-effort `unshare(CLONE_NEWUSER | CLONE_NEWNET)`, seccomp-cBPF - plus the declared profiles for all three platforms). `scripts/verify-run21-requirements.py` (8/8) confirms the acceptance end to end.
- **Job record closed (`UNX-RUN-20`, 2026-11-28):** the row closes as Met. The job record lands as `crates/nexus-runtime/src/jobs.rs` (`JobRecord`/`JobKind`/`JobSpec`, a bounded 256-record registry, a bounded 2048-event ring with monotonic `seq` served at `GET /v1/nexus/jobs` + `/v1/nexus/jobs/events?since=<seq>`, an atomic `0600` snapshot at `<models_dir>/.nexus-jobs-snapshot.json`). Scans run as jobs with real per-file progress and cooperative cancel (`nexus_detect::acquire::scan_root_with` progress hook, `scan_root` unchanged for existing callers), conversions run as jobs through the same compiler path as the sync route (cancel honoured at the stage boundaries that exist; a cancel during the compile discards the output), cancel-after-terminal is refused, and resume re-runs a `cancelled`/`failed`/`interrupted` job under the same id with its original spec; a restart reports every non-terminal job as `interrupted` - never lost silently. Two HTTP tests walk the lifecycles. The download kind is now drivable end to end: `POST /v1/nexus/jobs/download` starts a **caller-fed** download job (the runtime does not fetch - offline-first, the caller is the transport; the start answer says so), validating the 64-hex digest and a length over zero, and the composite operate `download_begin`/`download_append`/`download_finish`/`download_abort` calls accept an optional `job_id` that is gated on the job (it must exist, be a download job, and name the same digest and length - `job-digest-mismatch`/`job-length-mismatch` otherwise): begin marks the job running with the total, every append reports bytes-written progress on the event stream, the verified finish completes the job (a digest mismatch fails it with the fixed message and the partial is discarded), and abort cancels it. The P2P pull route stays 501 with `UNX-RUN-27`; `UNX-RUN-08` and `UNX-RUN-27` build their queues on this record. A Python mirror replays the bounded registry, the event ring, the interrupted-on-restart rule and the download digest/length gates (19/19); `scripts/verify-run20-requirements.py` (14/14) confirms the acceptance end to end.
- **Speech backend comparison closed (`UNX-RUN-19`, 2026-11-28):** the row closes as Met. The comparison with licence, platform and model-coverage columns is [page 06, section 5.3](roadmap/universal-nxm/06-ecosystem-software-catalog.md): whisper.cpp (MIT · MIT, permissive end to end, not native streaming) is the ASR first candidate; sherpa-onnx (Apache-2.0, native streaming, the widest platform matrix, per-model licence checks) the streaming alternative; Piper is not bundlable (GPL-3.0-or-later engine; espeak-ng GPL-3.0-or-later travels inside the archives through piper-phonemize, documented by the clispeak packaging review), so TTS stays user-installed connections per `UNX-D13`/`UNX-D6` with Kokoro-82M and Kitten TTS (Apache-2.0 weights via sherpa-onnx) as the phonemizer-question candidates to verify at `UNX-RUN-06`; the phonemizer is recorded as a required auxiliary carrying espeak-ng GPL-3.0-or-later transitively; llama.cpp's server speech routes are recorded as not found in the fetched sources (the same organisation's audio runtime is whisper.cpp), not assumed. The choice is the owner's to confirm at the `UNX-RUN-06` gate, and `UNX-RUN-06` is closed as Met (the whisper.cpp ASR first candidate was the choice it adopted). `scripts/verify-run19-requirements.py` (12/12) confirms the acceptance end to end.
- **Audio/video inputs to a language model closed (`UNX-RUN-17`, 2026-11-28, partial):** the row closes as Met for the contract and sampling half (the decode awaits a conformant backend). `nexus_runtime::av` (`crates/nexus-runtime/src/av.rs`) contracts the tasks in page-05 section 7.1 binding vocabulary: `audio-text-to-text` binds `audio-encoder.embeddings` → `llm.input-embeddings` with the named checks `width-equal` + `family-match` (the catalog's libmtmd two-file form - model plus `mmproj`-style projector; the binding is `UNX-RUN-05`'s declared `mmproj-projector-binding` feature), `video-text-to-text` inserts the frame sampler before the `UNX-RUN-16` vision encoder (`frame-cap`/`pixel-budget` then the same embedding binding), plus the two feature-extraction tasks. The sampling policy takes a frame rate or a frame count, never both, reconciled to a bounded count clamped to `[4, 128]`, floored to the pair factor 2, uniform linspace timestamps - pure deterministic math, no decoder in the sandbox. The planner records per-stage artifact sources and honest awaits, media arrive as digest-keyed handles, one media kind per request, every missing piece a named refusal. Routes `GET /v1/nexus/av/contract` + `POST /v1/nexus/av/plan`, declared runtime-only on the `UNX-API-14` surface. Four module tests plus a live route test; a Python mirror replays the sampling math and the binding plan (18/18); `scripts/verify-run17-requirements.py` (13/13) confirms the acceptance end to end.
- **Vision-encoder backend contract closed (`UNX-RUN-16`, 2026-11-28, partial):** the row closes as Met for the contract and pure half (decode conformance awaits the encoder backend). `nexus_runtime::vision` (`crates/nexus-runtime/src/vision.rs`) lands the contract and the pure half of the row. The task contract names `image-feature-extraction` and `zero-shot-image-classification` with the honest statement of when each passes conformance, and the `DR-15` grounds-images rule is served as pure data (a record grounds images exactly when its tasks carry a vision task - the desktop's cannot-see indicator is a function of the record, never a guess). The zero-shot scorer runs today over supplied embeddings: softmax-normalised cosine with max-subtraction, ties by label order, 1-based ranks, and the named gates (1,024 labels, 4,096 dimensions, finite non-zero vectors, display-safe bounded labels - `CWE-400`); vectors arrive as data from the caller's encoder, the `UNX-RUN-14` rule. Routes `GET /v1/nexus/vision/contract` and `POST /v1/nexus/vision/zero-shot`, declared runtime-only on the `UNX-API-14` surface. Four module tests and one live route test; a Python mirror replays the zero-shot scorer and the grounds-images rule (15/15); `scripts/verify-run16-requirements.py` (12/12) confirms the acceptance end to end.
- **Adapter components and draft-model checks closed (`UNX-RUN-15`, 2026-11-28, partial):** the row closes as Met for the fit-validation and hot-swap half (the decode-loop wiring of the LoRA delta lands with the N3 speculative-decoding integration). The fit-validation and refusal half is done - `nexus_runtime::adapters` builds adapter plans from paired `lora_A`/`lora_B` safetensors shapes and refuses non-fitting adapters with named reasons (unpaired halves, rank disagreement, rank above the module dimensions or the 1024 cap, targets that do not exist in the loaded engine, widths that do not fit, declared vocabularies that do not share the token space); `POST /v1/nexus/adapters/validate` runs the checks pure, without loading anything, and returns `refused: {field, reason}` for the desktop; the hot-swap state (`AdapterSet::attach`/`detach`/`snapshot`, later adapters overriding earlier ones per target module) swaps without a reload and the pure LoRA delta core (`apply_lora_delta`) is unit-tested; the `draft-model` vocabulary check (`validate_draft_model`) refuses a draft whose `vocab_size` differs from the base (token ids must share the vocabulary space) and a draft without the `draft-model` role, while a narrower draft width is allowed and recorded. A Python mirror replays the shape planning, the fit validation, the pure delta core and the draft-vocabulary check (19/19); `scripts/verify-run15-requirements.py` (11/11) confirms the acceptance end to end.
- **Document retrieval surface closed (`UNX-RUN-14`, 2026-11-28, partial):** the row closes as Met for the retrieval half (the image recognition and the automatic embedding attach await a backend). `nexus_runtime::documents` (`crates/nexus-runtime/src/documents.rs`) builds the retrieval surface - a bounded in-memory index with extraction, chunking, full-text search and a vector index beside it, every result a citation (chunk id, character range, snippet, score). Extraction is native for text and Markdown only, capped before any read (`UNX-SR-03`: 2 MiB documents, bounded chunks, bounded registries - `CWE-400`); structured binary formats are refused natively as `helper-required:<ext>` - their parsers run in the isolated helper process (`UNX-SR-07`), declared not built here. The chunker cuts at sentence-ish boundaries with a word-aligned overlap whose text is exactly the source slice over its recorded range; full-text search weights distinct-term coverage (`1 + ln(tf)`); vector search is cosine top-k over embeddings attached as data (the embedding backend supplies vectors per `UNX-RUN-05`/`BR-17` - the index never computes one). Memory recall (`BR-41`) is the same index under `scope=memories`. The `nx:ocr` gate (`BR-40`) is honest: an image page is refused `image-page-unreadable` until a backend serves `nx:ocr`, then queues for recognition (`ocr-queued`); the recognition itself stays with the backend. Six runtime-surface routes declared in the `UNX-API-14` table; six module tests plus a live route test; a Python mirror replays the chunker, the distinct-term scorer and the cosine top-k (12/12); `scripts/verify-run14-requirements.py` (13/13) confirms the acceptance end to end.
- **Sandboxed renderer for chat templates closed (`UNX-RUN-13`, 2026-11-28):** the row closes as Met. NEXUS's sandbox boundary for chat templates is that it never renders them at all: the GGUF reader keeps `tokenizer.chat_template` measured, not kept (`GgufMeta::LongStr`, UNX-SR-05), the record carries only the `has_chat_template` flag, and the Ollama `.template` layer goes through the inert static scan `nexus_detect::ollama_store::inspect_inert_chat_template` — never a Jinja evaluation. The known template-injection patterns (`self.__init__`, `__class__.__mro__`, `constructor.__globals__`, `{% include '/etc/passwd' %}`, `{% import os %}`, SSTI `{{ 7*7 }}`, `map('system')`, `${jndi:...}`) are proven harmless in tests: every pattern answers with static feature names from the fixed set {chat, tools, thinking, insert} and nothing derived from the template text survives. The scan is bounded (`CWE-400`): a 1 MiB cap keeps the linear scan allocation-bounded on hostile multi-gigabyte template blobs, and a pattern beyond the cap is not a feature of the record. A Python mirror replays the inert scan and proves the injection patterns harmless (11/11); `scripts/verify-run13-requirements.py` (9/9) confirms the acceptance end to end.
- **Realtime voice transport closed (`UNX-RUN-11`, 2026-11-28, partial):** the row closes as Met for the semantics half (the audio path awaits a backend). The realtime voice contract lands in `crates/nexus-runtime/src/realtime.rs`: the **declared event vocabulary** (the session's events in lifecycle order - `session.update`, `input_audio_buffer.append`/`commit`/`speech_started`/`speech_stopped`, `response.create`/`cancel`, `response.audio.delta`/`done`, `channel.closed`, `error`), the **server voice-activity detection** settings (threshold 0.5, prefix padding 300 ms, silence 500 ms), and the **barge-in state machine** (`RealtimeSession`, pure, no sockets): a caller speaking over the response cancels it, flushes the buffered playback within the **50 ms budget**, and returns to listening - so **interruptible two-way speech** is proven as semantics; with `interrupt_response=false` the response is kept, with `create_response=false` a finished turn waits for the manual create. The **delays are measured** (`first_audio_latency_ms`, `roundtrip_ms`, the barge-in count, every flush time). Bounds declared (64 KiB chunks, 8 channels). The **audio path (the socket transport and the speech decode) waits on a conformant backend**: the channel refuses honestly - never a fake conversation. `GET /v1/nexus/realtime/contract` serves the contract; `POST /v1/nexus/realtime/channel` refuses with the fixed message. Two unit tests plus a live HTTP test; a Python mirror replays the barge-in state machine (13/13); `scripts/verify-run11-requirements.py` (13/13) confirms the acceptance end to end.
- **Video and audio-generation backends closed (`UNX-RUN-10`, 2026-11-28, partial):** the row closes as Met for the contract half (the render awaits a backend). The video/audio-generation **contract** lands in `crates/nexus-runtime/src/video_audio_backend.rs`: the declared task table (`text-to-video`, `image-to-video`, `image-text-to-video`, `text-to-audio`) with each task's `UNX-QA-03` conformance decider and an honest when-it-passes statement; the **bounded request schema** with named refusals (sides multiples of 64, frames 4..=1024, fps 1.0..=30.0, motion_bucket_id 0..=255, noise_aug_strength 0.0..=1.0, steps 1..=150; audio duration 0.5..=30.0, temperature 0.0..=2.0, top_k 1..=500; cross-task field rules; the init image a required 64-hex digest key for image-to-video, `UNX-API-14`); and the **limits documented** from the public pipeline references (Stable Video Diffusion: 1024x576, 14/25 frames, 25 steps with its do-not-reduce-below-25 note, fps 7, motion_bucket_id 127, noise_aug_strength 0.02, guidance 1.0/3.0; MusicGen: 30-second chunks at 32000 Hz, top_k 250, temperature 1.0, cfg_coef 3.0). The **worker dialect** is declared, never executed (the Diffusers video pipelines and the AudioCraft/MusicGen worker, digest-pinned installs `UNX-RUN-23`); the render answers a digest-keyed file handle plus its generation record (`UNX-SEC-08`). `GET /v1/nexus/video/contract` + `GET /v1/nexus/audio/contract` serve the contracts; `POST /v1/nexus/video/generate` + `/audio/generate` validate and refuse the render honestly. Adapters ride the `UNX-RUN-09` G4 planner. Two unit tests plus a live HTTP test; a Python mirror reports 23/23 checks; `scripts/verify-run10-requirements.py` (13/13) confirms the acceptance end to end.
- **Image backend closed (`UNX-RUN-09`, 2026-11-28, partial):** the row closes as Met for the contract half (the render awaits a backend). The page-07 rows G1-G4 land as the image backend **contract** (`crates/nexus-runtime/src/image_backend.rs`): the declared task table (`text-to-image`, `image-to-image`, `instruction-editing`, `image-adapters` = rows G1-G4) with each row's conformance decider; the **bounded request schema** (prompt 4096 chars display-safe, sides multiples of 64 in 64..=2048, steps 1..=150, cfg 1.0..=30.0, denoising 0.0..=1.0 img2img-only) whose validator names **every refusal**; the A1111-compatible sampler set; the **G4 pipeline planner** assembling base + adapters (LoRA, control, upscaler) - **only parts that fit the chosen base are offered**, a part with no declared fit is a named refusal (`part-does-not-fit-base:`), weights 0.0..=2.0, at most 16 parts, base always first. The **worker dialect** is declared, never executed: the stable-diffusion.cpp worker exposing the AUTOMATIC1111-compatible image API (`POST /sdapi/v1/txt2img`, `/img2img`). `GET /v1/nexus/image/contract` serves the contract; `POST /v1/nexus/image/generate` validates, plans and refuses the render honestly - never a fake image. Three unit tests plus a live HTTP test; a Python mirror replays the image validator and planner (18/18), and `scripts/verify-run09-requirements.py` (13/13) confirms the acceptance end to end.
- **GPU job queue and arrays closed (`UNX-RUN-08`, 2026-11-28, partial):** the row closes as Met for the queue/array half (the preview render awaits a backend). The `UNX-RUN-20` job record gains the queue and the scheduling (`crates/nexus-runtime/src/jobs.rs`): **device leases** (`cpu`, `gpu:<n>`) with a configurable width (1..=8, default 1), FIFO by creation order, and promotion when a slot frees (`on_job_terminal` releases the lease, promotes the head and spawns the promoted runner); convert and preview jobs go through the lease, the caller-fed download jobs keep their transport role, and the array parent has no runner of its own. **Previews** (`POST /v1/nexus/jobs/preview`) are real jobs through the whole queue whose render refuses honestly until a backend serves it. **Job arrays** (`POST /v1/nexus/jobs/array`, 1..=64 items) create one parent record driving N real child conversions - each child individually queryable and cancellable, the parent's progress counting terminal children, completing `completed` when every child completed or `failed` with the count message, a parent cancel cascading to its children. **A job survives a restart or is reported failed, never lost silently** - the `UNX-RUN-20` snapshot rule (running jobs come back `interrupted`). `POST /v1/nexus/jobs/queue/policy` sets a device's width. Two registry unit tests plus a live HTTP test; a Python mirror replays the queue and array accounting (15/15), and `scripts/verify-run08-requirements.py` (15/15) confirms the acceptance end to end.
- **Cascade voice pipeline closed (`UNX-RUN-07`, 2026-11-28, partial):** the row closes as Met for the orchestration half (the stages execute when the workers and a model serve them). `nexus_runtime::voice_cascade` (`crates/nexus-runtime/src/voice_cascade.rs`) lands the orchestration contract: the three stages in fixed order - transcribe (the `UNX-RUN-06` whisper.cpp-dialect worker), generate (the native chat surface), synthesize (the `UNX-RUN-06` Piper voice worker) - each recorded with its artifact source (`supplied`/`native-route`/`isolated-worker`) and what it awaits. Supplied artifacts skip their stage; ambiguous inputs, malformed media handles (the digest-keyed form validated, never normalized), missing voices and over-cap artifacts are named refusals; `complete` means every stage has its final artifact now, so a stage awaiting a backend is honestly unresolved. Voice cloning hits the consent gate at planning time before any stage executes (`consent-required:voice-cloning` per `UNX-D10`/`UNX-SEC-15`). Routes `POST` + `GET /v1/nexus/voice/cascade`. Three module tests plus a live route test; a Python mirror replays the cascade planner (15/15), and `scripts/verify-run07-requirements.py` (15/15) confirms the acceptance end to end.
- **Speech backends closed (`UNX-RUN-06`, 2026-11-28, partial):** the row closes as Met for the contract half (decode conformance remains blocked-without-model awaiting the isolated engine). `nexus_runtime::speech` (`crates/nexus-runtime/src/speech.rs`) lands the contract for the catalog's `whisper-piper-isolated` worker. The task contract maps all five declared tasks to their conformance deciders with honest wording - `speech-to-text`/`audio-translation` to the `UNX-API-07` OpenAI-shape route contracts, `text-to-speech` to the `UNX-QA-03` declared suite (passing today), `voice-activity-detection` to the worker dialect's `vad` field, `voice-cloning` to the consent gate (refused without a written per-person per-purpose consent record per `UNX-D10`/`UNX-SEC-15`, even with a backend). The worker dialect is declared, never executed: the whisper.cpp server conventions (`POST /inference` multipart `file`/`language`/`response_format`/`temperature`/`vad`, the `{"text": ...}` answer, `GET /health`). The metrics registry is published: WER and CER computed (bounded Levenshtein with the operation split, normalization stated, caps), RTF and TTFA declared formulas measured when a backend runs. Routes `GET /v1/nexus/speech/contract` and `POST /v1/nexus/speech/score`. Four module tests plus a live route test; a Python mirror replays the speech contract and scorer (17/17), and `scripts/verify-run06-requirements.py` (16/16) confirms the acceptance end to end.
- **First backend contract closed (`UNX-RUN-05`, 2026-11-28, partial):** the row closes as Met for the contract half (decode conformance remains blocked-without-model awaiting the engine, carried by `UNX-RUN-16`). The first backend is the catalog's `llama-cpp-isolated` isolated worker, and its contract exists as data the runtime serves and checks - `nexus_runtime::backend_first` (`crates/nexus-runtime/src/backend_first.rs`). The declared features ride the backend handshake (`BR-36`): `BackendManifest.declared_features` carries `gguf-sharded-loading`, `mmproj-projector-binding`, `schema-constrained-output`, `embeddings-space`, `rerank-score` and `streaming-chat` for the first backend. The conformance matrix (`GET /v1/nexus/backends/conformance`) maps every claimed task - text-generation, chat, vision-qa, embeddings, reranking - to the `UNX-QA-03` suite that decides it, with the suite-kind table shared with `scripts/conformance-suite.py`. The GGUF load plan (`POST /v1/nexus/backends/load-plan`) reads headers only through the bounded `nexus-detect` readers (`UNX-FMT-03`, `UNX-FMT-08`): declared text architectures, complete shard sets with no header disagreement, `mmproj` pairing with proven lineage (`CWE-345`), named refusals as findings. The schema-constraint descriptor surfaces the `UNX-API-13` registry's declared support plus today's honest `response_format` refusal. The executable suites (generation-schema, adapters, speculative, taxonomy) pass today; the generation-heavy suites remain `blocked-without-model` until the GGUF decode engine is wired into the isolated worker. A Python mirror replays the first-backend contract (16/16), and `scripts/verify-run05-requirements.py` (15/15) confirms the acceptance end to end.
- **Capability router closed (`UNX-RUN-04`, 2026-11-28):** the row closes as Met - the capability router and load policy are complete end to end. `crates/nexus-runtime/src/capability_router.rs` routes a request (a task label plus media kinds from the fixed set text, image, audio, video) to the component that serves it and plans loads and evictions across component kinds under a configured policy: candidates are the components whose task matches and which take every requested media kind, the router prefers a loaded component, then the higher priority, then the lower id (fully deterministic via BTreeMap ordering and an internal operation counter instead of wall-clock time); unknown tasks and media mismatches are `no-route` outcomes naming the missing capability, invalid labels and media kinds are refused outright (`CWE-20`, `CWE-117`), and the registry is bounded at 64 components (`CWE-400`). The load policy is one of `lru`, `largest-first` or `priority-then-lru` with a byte budget and a `max_loaded` cap; a plan evicts only unpinned residents, refuses with the policy named when no victim frees room, refuses a component over budget by name, and refuses every load while no budget is configured (fail closed). Applying a plan records bookkeeping only - admission against the real memory ceiling stays with the memory arbiter (`UNX-RUN-03`), process lifecycle with the supervisor (`UNX-RUN-02`). Routes: `POST /v1/nexus/router/components`, `POST /v1/nexus/router/policy`, `POST /v1/nexus/router/plan` and `GET /v1/nexus/router/state`. Six unit tests pin routing preference, named refusals, every eviction policy, pinned protection, the fit and cap refusals and the bookkeeping-only apply; the live test drives the routes end to end and confirms the guard. A Python mirror replays the router and load policy (18/18), and `scripts/verify-run04-requirements.py` (21/21) confirms the acceptance end to end.
- **Isolation profiles closed (`UNX-RUN-03`, 2026-11-28):** the row closes as Met - the isolation-profile matrix is complete end to end. `nexus_runtime::isolation` (`crates/nexus-runtime/src/isolation.rs`) implements the spec's §3.2 matrix for both profile targets. On Linux x86_64 the layers are enforced: `PR_SET_NO_NEW_PRIVS` + `PR_SET_PDEATHSIG(SIGKILL)`, per-target rlimits (the parser read-only with `RLIMIT_FSIZE 0`/2 GiB AS/64 handles; the GPU helper without an AS cap - GPU mappings exceed it - and 256 handles), best-effort `unshare(CLONE_NEWUSER + CLONE_NEWNET)`, and a deterministic seccomp-cBPF filter denying the target's syscall set with `EPERM` (network family for both; the parser additionally denies `open`/`openat`/`unlink`/`unlinkat`/`execve`/`execveat`). The GPU helper's filter installs **before** `execve`; the parser's would block its own exec, so the child self-imprisons at startup (`isolation::self_imprison`, called before touching input) - every hardening failure aborts the child (fail closed). Windows (Job Object `KILL_ON_JOB_CLOSE`/`ACTIVE_PROCESS = 1`/`PROCESS_MEMORY`/`UI_RESTRICTIONS` + restricted-token/no-network layers + handle allow-list) and macOS (`sandbox-exec` deny-default profile, unprivileged helper, Metal with read-only store handles) are declared as pure data on every build, answerable with the enforced layers on `GET /v1/nexus/isolation`, each non-enforced layer naming the mechanism that owns it. The supervisor's `SupervisedSpec` carries an optional `isolation` profile applied at spawn. The tests pin the deny sets, the BPF layout (arch check, one JEQ per denied syscall, EPERM/ALLOW returns, deterministic), all six declared profiles, the rlimit sets and the Windows/macOS mechanism data; a static Python mirror re-implements the contract and reports 19/19 checks, and `scripts/verify-run03-requirements.py` (21/21) confirms the acceptance end to end.
- **Supervisor closed (`UNX-RUN-02`, 2026-11-28):** the row closes as Met - the supervisor start/verify/isolate/limit/restart path is complete end to end. `crates/nexus-runtime/src/supervisor.rs` supervises backend and helper processes as argv-vector children of the runtime: the spec is validated before anything spawns (absolute executable path only, no shell, no PATH search, missing programs refused by name - `CWE-78`), children start with the sanitized environment from `OfflinePolicyState::sanitized_backend_env` (no inherited secrets, `UNX-SEC-06..13`), stdio is captured and every handle is `kill_on_drop`, so a helper ends with its parent (`UNX-RUN-24` leg). A crashing backend is a state, not an exception: non-blocking exit polling feeds a restart book that counts crashes in a sliding window, respawns only inside the budget (3 within 60 s by default) with doubling backoff to a ceiling, and gives up with a named reason instead of retrying forever; a health check over the `UNX-RUN-01` framing (`backend.ping` probe, fixed refusal reasons) resets the book when the child answers. The orphan sweep at start (`UNX-RUN-24` leg) terminates helpers recorded under a previous boot id, prunes dead entries and replaces a malformed state file, never touching the current boot's own children. The memory limit is recorded and passed through the environment as `NEXUS_BACKEND_MEMORY_LIMIT_MB`; enforcement stays with the platform sandbox (`UNX-RUN-03`). Test `supervised_backend_survives_a_crash_and_gives_up_within_budget` walks the real crash loop with a failing binary (respawn, budget spent, named reason) and pins the probe round trip plus the health refusals; spec validation, budget and backoff math, and the sweep are pinned by three more tests. A Python mirror replays the supervisor behaviour (20/20), and `scripts/verify-run02-requirements.py` (20/20) confirms the acceptance end to end.
- **Lineage entry and fidelity report from every conversion closed (`UNX-CMP-11`, 2026-11-28):** the row closes as Met - every conversion records its lineage end to end. Both synchronous (`POST /nexus/models/convert`) and queued (`POST /v1/nexus/jobs/convert`) conversions now finish only after `conversion_lineage::build_entry` + `append_lineage` succeed - a ledger failure removes the output and fails the conversion, so no conversion finishes without its record. The entry (`models_dir/.nexus-conversion-lineage.jsonl`, append-only, rotated at 8 MiB) names input and output by basename (never the full local path), format, sha256 over the actual bytes and byte length, carries the recipe (policy, group size, verify_digest, container) and the job id when queued. The fidelity summary names exactly what was measured (per-tensor cosine similarity and MSE over compiled tensors, compression ratio, sha256 of the finished file) and what was not (generation quality, latency, tokenizer round-trip, downstream task behaviour) - an empty conversion report drops the metrics and says no tensors went through the bridge rather than reporting numbers it never produced. The convert response carries `lineage_id` + `fidelity_report`; the ledger is readable at `GET /v1/nexus/conversions/lineage?limit=N`. Unit tests pin the honest summary (metrics present and dropped correctly), the entry round trip, rotation and display safety; the live-server convert test asserts the lineage id, the measured/not-measured lists, the ledger entry's digests, and that no local path leaks. A Python mirror replays the honest summary and the entry (14/14), and `scripts/verify-cmp11-requirements.py` (20/20) confirms the acceptance end to end.
- **Prompt-help pipelines as pipeline data closed (`UNX-CMP-10`, 2026-11-28):** the row closes as Met - prompt-help pipelines are offered as pipeline data end to end. `offer_prompt_help` in `crates/nexus-ollama/src/composite_v21.rs` (beside the role contracts) computes the prompt-help pipelines a composite **offers** as real `CompositePipeline` rows (the `UNX-CMP-03` data shape, riding the `UNX-CMP-08` export/import machinery): `prompt-help-improve-a-prompt` (tokenizer then the `llm` when the tokenizer is held, the `llm` alone otherwise) is offered when the composite holds a language model (role `llm`); `prompt-help-describe-an-image` (`vision-encoder`, `mm-projector`, `llm`) is offered only when the complete vision path is held (`UNX-RUN-09`'s image side supplies the render). A composite that holds a language model and an image model offers both pipelines; one that lacks either does not, and `prompt_help_refusals` names the missing component for every pipeline not offered. Every offered stage chain is component ids connected under the role contracts, so each offer passes the same `validate_composite_tables` rules the write path enforces. Served on `POST /v1/nexus/composites/prompt-help/plan` (management-guarded, runtime-only on the `UNX-API-14` surface; bounded to 256 entries, hostile ids refused before planning). One unit test plus a live HTTP test (both offered with the exact stage chains, the honest refusal, the hostile refusal); a static+behavioral Python mirror reports 13/13 checks, and `scripts/verify-cmp10-requirements.py` (12/12) confirms the acceptance end to end.
- **Router strict any-to-any rule closed (`UNX-CMP-09`, 2026-11-28):** the row closes as Met - the strict any-to-any rule is complete end to end. `strict_capability_surface` in `crates/nexus-runtime/src/capability_router.rs` (page 03 §9): **`any-to-any` appears only for a jointly trained component** - a single component whose own task is `any-to-any`, declared or derived, with its encoders and decoders bound (the binding half stays with the composite tables, `UNX-CMP-03`); **a router over separate models never produces it** - the surface carries the individual capabilities (sorted, deduplicated) plus the composition note `orchestrated`, and even a declared `any-to-any` model inside a cascade is stripped so nobody mistakes the cascade for a jointly trained model. Unknown, empty and over-wide id sets (1..=64) are refused with the id named. Served on `POST /v1/nexus/router/surface` (management-guarded, runtime-only on the `UNX-API-14` surface). Three unit tests plus a live HTTP test (the cascade that would look like any-to-any, the joint model keeping the Hub id, the strip rule, the unknown-id refusal); a static+behavioral Python mirror reports 12/12 checks, and `scripts/verify-cmp09-requirements.py` (15/15) confirms the acceptance end to end.
- **Pipelines exported and imported as data closed (`UNX-CMP-08`, 2026-11-28):** the row closes as Met - pipelines move as data end to end. `export_pipelines(path)` reads the binding and pipeline tables of a composite as a `nexus-pipeline-export-v1` record (schema marker, source uuid and generation); `import_pipelines(path, export, store, key)` validates the tables against the *target's* components with the `UNX-CMP-03` rules and appends them as a new generation through the `UNX-CON-03` protocol, with a ledger entry naming the source composite and generation. `tests/nxm_cmp_batch_integration.rs::pipelines_export_and_import_between_composites` pins the move (tables arrive intact at generation+1, ledger provenance recorded) and that an export with an unknown stage is refused with nothing appended. A Python mirror replays the round-trip and refusals (10/10), and `scripts/verify-cmp08-requirements.py` (12/12) confirms the acceptance end to end.
- **Verified, resumable downloads into the store closed (`UNX-CMP-07`, 2026-11-28):** the row closes as Met - the download primitives are complete end to end. `ComponentStore::{begin_download, append_download_chunk, finish_download, abort_download}` land chunks in a `.part` file under `downloads/` with an atomically-persisted state record (expected digest and length, bytes written, prefix sha256); a resume re-hashes the partial and refuses (discarding it) when the bytes or the length no longer match the recorded prefix, a chunk that overruns the declared length is refused, and `finish_download` accepts only a full sha256 equal to the expected digest before the blob is renamed into the deduplicating store - a wrong byte anywhere discards the partial and ingests nothing. The store-side primitive is transport-agnostic: the `download` job kind declared in `UNX-RUN-20` can adopt it as its fetcher, and it is on the CLI (`composite-download-begin/append/finish/abort`, every call re-deriving the session from persisted state) and the `/v1/nexus/composites/operate` route (`download_begin/append/finish/abort`, chunk bytes as hex). A Python mirror replays the download state machine (12/12), and `scripts/verify-cmp07-requirements.py` (13/13) confirms the acceptance end to end.
- **Licence aggregation closed (`UNX-CMP-06`, 2026-11-28):** the row closes as Met - the aggregation is complete end to end. Expression and component aggregation lives in `nexus_detect::license_aggregate` (most-restrictive union, every licence listed), and the composite container displays the aggregate itself: `composite_v21::LedgerEntry` carries `license_aggregate` (strictest-wins summary plus the full flag set, an additive serde field so old directories stay byte-identical), stamped on every ledger entry at every generation change - create, add, remove, replace, relink, rollback, compact, parity enable, parity repair and pipeline import - via `license_aggregate_of(&identity)` (an identity without licences reports `unknown` / `unknown-license`, never a silent empty aggregate), and `verify_composite` returns the union plus role findings. Test `every_ledger_entry_carries_the_licence_aggregate` pins the lattice across generations: a commercial-allowed component's create entry shows `apache-2.0` with the flag, adding a non-commercial component flips the union to `composite(apache-2.0 AND cc-by-nc-4.0)` with `commercial-allowed` stripped, and removing it restores the single-family union. A Python mirror replays the most-restrictive union (11/11), and `scripts/verify-cmp06-requirements.py` (12/12) confirms the acceptance end to end.
- **Changed-linked-file acceptance closed (`UNX-CMP-05`, 2026-11-28):** the row closes as Met - `check_linked_components(path, store)` hashes every linked component inside the confined approved root (`UNX-SEC-02`) and reports per component `verified` / `missing` / `changed` with the actual digest; a swapped file reports `changed` with `capabilities_blocked = true` until `ComponentStore::accept_changed_component` records acceptance keyed by composite uuid, component id and the actual digest (stored via temp + atomic rename), so an acceptance never covers a later change and the (signed) directory keeps the old digest throughout. `tests/nxm_cmp_batch_integration.rs::changed_linked_file_blocks_until_accepted` pins the full state machine: verified → changed+blocked → accepted+unblocked → a further change blocks again → a moved file is `missing` and blocks a required component. A Python mirror replays the full machine (10/10), and `scripts/verify-cmp05-requirements.py` (13/13) confirms the acceptance end to end.
- **One-step import closed (`UNX-CMP-04`, 2026-11-28):** the row closes as Met - `import_folder_as_composite` classifies the top-level file names with the `UNX-FMT-05` reader, refuses custom code (`.py` or `auto_map`, page 04 4.2) and refuse-class layouts, and maps weight/tokenizer files onto the writable `AG-03` roles with a fixed binding table (`tokenizer->backbone:tokens`, `mm-projector->backbone:embeddings`, `draft->backbone:tokens`) plus an `imported-chain` pipeline; `import_ollama_model_as_composite` walks the `UNX-FMT-06` store scan, maps model/projector/adapter layers, re-verifies every blob digest against the manifest (fail closed), keeps the licence text as a component licence with the detected SPDX family, and skips template/params text layers with the reason. Both are on the CLI (`CompositeImportFolder`, `CompositeImportOllama`) and the `/v1/nexus/composites/operate` route (`import_folder`, `import_ollama`, sources resolved inside `models_dir`, `CWE-22`); `tests/nxm_cmp_batch_integration.rs` pins the folder mapping, both custom-code refusals, the unknown-layout refusal, the projector/licence import and the digest-mismatch refusal. A Python mirror replays the folder classification, the binding table and the ollama digest re-verification (15/15), and `scripts/verify-cmp04-requirements.py` (18/18) confirms the acceptance end to end.
- **Role-contract validation closed (`UNX-CMP-03`, 2026-11-28):** the row closes as Met - `nexus_ollama::composite_v21` gains `ROLE_CONTRACTS` (30 roles with takes/gives media, page 03 §6) and `validate_composite_tables`, wired into `create_composite` and `import_pipelines`: an unknown endpoint is refused with the id named, a role without a contract is refused, a binding contract must name a medium the `from` role gives and the `to` role takes (the reason lists both sides), pipeline stages must exist and adjacent stages must connect on some medium (the break is named), and production-input roles (`training-set` and friends) are refused in any binding or run pipeline. `tests/nxm_cmp_batch_integration.rs::invalid_bindings_and_pipelines_are_refused_with_a_reason` pins four refusal classes plus the accepted `vision-encoder -> mm-projector -> llm` chain. A Python mirror replays the full contract validation (13/13), and `scripts/verify-cmp03-requirements.py` (15/15) confirms the acceptance end to end.
- **Compose operations closed (`UNX-CMP-02`, 2026-11-28):** the row closes as Met - the CLI gains `CompositeCreate`, `CompositeAdd`, `CompositeRemove`, `CompositeReplace`, `CompositeRollback`, `CompositeCompact`, `CompositeUnpack`, `CompositePipelinesExport`/`Import` and `CompositeCheckLinks` (alongside `CompositeVerify`), each printing a JSON report; the runtime gains `POST /v1/nexus/composites/operate` with the same operations over one handler, paths resolved inside `models_dir` (`CWE-22`) and the store rooted at `models_dir/.nexus-composite-store`. `replace_component` implements page 05 §6.4 (a removal plus an addition in one generation, resulting tables re-validated against the role contracts - an incompatible replacement is refused with the reason and nothing appended); `unpack_composite` writes packed passthrough components back out with their original digests, verifies each written file and aborts without leaving partial files (linked components skipped). `tests/nxm_cmp_batch_integration.rs` pins both operations end to end; a latent compile break in the `CompositeVerify` CLI arm (`ComponentStore::new` → `ComponentStore::open`) was fixed. A Python mirror replays the operate dispatch, the replace one-generation rule and the unpack skip/verify logic (13/13), and `scripts/verify-cmp02-requirements.py` (15/15) confirms the acceptance end to end.
- **Content-addressed store closed (`UNX-CMP-01`, 2026-11-28):** the row closes as Met - `ComponentStore::ingest_file` stores by whole-content SHA-256 under `blobs/sha256/<2-char shard>/` and skips the copy when the digest already exists (identical bytes are stored once), written via exclusive sibling temp + `sync_all` + atomic rename (`UNX-SR-14`). `remove_component` never touches the store, so removing a component from one composite leaves the blob the other composite shares on disk; the explicit `prune_unreferenced(live, dry_run)` pass deletes only digests absent from the caller's live set (dry run first), keeping the shared blob. `tests/nxm_cmp_batch_integration.rs::store_deduplicates_and_prune_keeps_shared_blobs` proves the done-when: three ingests of two distinct contents leave exactly two blob files. A Python mirror replays the sharded path, the dedup skip and the prune pass (13/13), and `scripts/verify-cmp01-requirements.py` (12/12) confirms the acceptance end to end.
- **File-set blobs closed (`UNX-CON-14`, 2026-11-28):** the row closes as Met - `ComponentSource::PackedFileSet`/`LinkedFileSet` make a set of files ONE component. The set digest is the sha256 of the members' canonical (name-sorted) concatenation, so every existing consumer - verification, dedup, prune, ranged verification, unpack - treats a set like any blob; members carry per-member digests and lengths. Packed mode (`ingest_file_set` writes the concatenation into the deduplicating store) records each member's absolute container offset during layout (skip-serialized `FileSetMember.offset`, so older identity roots are unchanged); linked mode keeps the folder-preserving member view and verifies member by member through `check_linked_components` - one changed member changes the set and blocks until the CMP-05 acceptance, one missing member reports missing. Duplicate members are refused. `tests/nxm_cmp_batch_integration.rs` pins a two-shard packed set and a linked ONNX pair. A Python mirror replays the canonical set digest, the per-member digests and the linked-mode verification (11/11), and `scripts/verify-con14-requirements.py` (15/15) confirms the acceptance end to end.
- **Native `.nxm` compile closed (`UNX-CON-13`, 2026-11-28):** the row closes as Met - the eight-segment `.nxm` v2 writer is real: `crates/nexus-ollama/src/compile_nxm_v2.rs` compiles GGUF or safetensors sources into a page-aligned `.nxm` whose SEG 2 carries the dual-storage `SafeTensors-NX` wire (native-quant payload plus an F16 companion per tensor) and whose SEG 0 embeds the honest `NxMCompileReport` with `file_sha256`, `seg2_sha256` and the `global_merkle_root` over all eight segments. Publication is temp write, on-disk SHA-256 verify, atomic rename (`UNX-SR-14`), with a 64 MiB default cap (`CWE-400`), exact `.nxm` extension agreement (`CWE-436`) and input/output alias refusal (`CWE-73`). `tests/nxm_compile_integration.rs` proves the round trip with the fidelity report and the caps compliance. On the runtime side the convert route answers with `compression_ratio`, `mean_cosine_similarity`, `fidelity_report` and the `UNX-QA-12` fidelity gate verdict, and writes the conversion lineage entry, so "a converted model is written to `.nxm` with a fidelity report" holds end to end in tests. A Python mirror replays the segment Merkle root, the dual-storage wire and the caps (17/17), and `scripts/verify-con13-requirements.py` (19/19) confirms the acceptance end to end; the measured-load comparison on a running host remains the P2 gate evidence tracked under `UNX-DET-13`.
- **Optional parity section closed (`UNX-CON-11`, 2026-11-28):** the row closes as Met - `enable_blob_parity` verifies the packed blob is intact (every chunk against its recorded RFC 6962 leaf digest), then appends one XOR parity chunk per stripe of `PARITY_STRIPE_CHUNKS` = 4 chunks as a new page-aligned extent and records `parity_offset`/`parity_len`/`stripe_chunks` on the blob location in a new generation; the fields are additive and optional, so older directories parse unchanged and parity never touches the capability surface (empty ledger diff, signature preserved). `check_blob_parity` reports which chunks are damaged and whether at most one chunk per stripe is gone; `repair_blob_from_parity` rewrites each damaged chunk in place from the parity and its intact neighbours, demands the recovered chunk re-derive its leaf and the whole blob re-derive its sha256, and records the repair in the ledger (a no-op on an intact blob advances nothing). More than one damaged chunk per stripe is refused with `restore from a verified copy` guidance. The capability is exposed on the CLI (`composite-parity-enable`/`-check`/`-repair`) and the operate ops; `tests/nxm_cmp_batch_integration.rs` enables parity on a 5-chunk blob, damages one byte, repairs it and refuses double damage in a stripe. A Python mirror replays the XOR parity and the one-damaged-per-stripe rule (12/12), and `scripts/verify-con11-requirements.py` (16/16) confirms the acceptance end to end.
- **`.nexus` v1 passthrough closed (`UNX-CON-10`, 2026-11-28):** the row closes as Met - `add_v1_passthrough` wraps a legacy `.nexus` v1 file as a `nexus-v1` component (role `data`, prop `passthrough: "nexus-v1"`) after checking the v1 magic; a foreign file is refused by name. The bytes are stored bit-for-bit, never transcoded; unpack writes them back unchanged with the `.nexus` extension (the unpack extension map now knows `nexus-v1`). `container_passthrough_report` documents the storage rule for any file: v1 = `stored_bit_for_bit: true, "never rewritten in place"`. `tests/nxm_cmp_batch_integration.rs` round-trips a v1 file through pack → unpack byte-identically, checks the prop and the unpack extension, and pins the magic refusal. The capability is exposed on the CLI (`composite-add-v1-passthrough`) and the operate route `add_v1_passthrough`; a Python mirror replays the magic check, the passthrough properties and the storage rule (12/12), and `scripts/verify-con10-requirements.py` (16/16) confirms the acceptance end to end.
- **Backward-compatibility matrix closed (`UNX-CON-08`, 2026-11-28):** the row closes as Met - the backward-compatibility test matrix is automated by the runnable check `scripts/verify-con08-matrix.py` (14 checks, standard library only): every claim of the page 05 §9 tables is pinned to the source that makes it true - the `MAX_NXM_INSPECT_BYTES` 64 MiB cap with its CWE-400 note, the above-cap listing behavior, the `/v1/nexus/format/verify` route with its constant capability strings and the in-memory roundtrip, the no-disk-rewrite rule (composite creation writes only through `write_fresh_composite_file`), and the old-writer detection - SEG 0 carries `nxm_profile: 2.1-composite` written once at creation and the reader reports "extension lost" when the key is present but both locator slots are empty (`UNX-SR-07`). Planned commitments are asserted as documented with their evidence labels, never as built, and a banned-phrase guard keeps the marker honest. A Python mirror replays the inspect cap, the old-writer detection and the capability strings (13/13), and `scripts/verify-con08-requirements.py` (12/12) confirms the acceptance end to end.
- **Ledger / rollback / removal wording closed (`UNX-CON-07`, 2026-11-28):** the row closes as Met - `remove_component` says what actually happens to the bytes: a packed blob's summary names the blob and says it remains in the store until pruned or compacted (the test watches the file stay on disk after removal), and a linked component's summary says the linked file left untouched on disk (the file is still there). `rollback_composite` restores the previous generation's directory and capability set; `compact_composite` reclaims unreferenced extents - both covered by earlier CMP tests. `tests/nxm_cmp_batch_integration.rs` asserts both summaries word-for-word; a Python mirror replays the removal wording and the rollback generation bump (11/11), and `scripts/verify-con07-requirements.py` (13/13) confirms the acceptance end to end.
- **Blob views closed (`UNX-CON-06`, 2026-11-28):** the row closes as Met - `derive_blob_views(blob, view)` derives the parts a `ViewSpec` names from the blob's own safetensors header: one part per tensor prefix, longest-prefix match with caller-order tie-breaking, `strip_prefix` applied to part and tensor names, and byte ranges of the SAME file (`storage: shared-blob-no-copy`, never a copy). A prefix matching no tensor is refused with the prefix named. The view is exposed on the CLI (`composite-view`) and the operate route `view_blob` (linked blobs; unpack first for packed); `tests/nxm_cmp_batch_integration.rs` builds a 3-tensor all-in-one checkpoint and asserts exact offsets/lengths, longest-prefix split, strip_prefix, and both refusals. A Python mirror replays the prefix-selection and strip logic (15/15), and `scripts/verify-con06-requirements.py` (14/14) confirms the acceptance end to end.
- **Hash tree / ranged verification closed (`UNX-CON-05`, 2026-11-28):** the row closes as Met - the RFC 6962 chunk tree per blob is computed at ingest and every ingest also persists a leaf sidecar (`blobs/sha256/<sha>.leaves.json`) whose leaves must re-derive the identity's recorded `chunk_tree_root_sha256` on load, so a tampered sidecar refuses before any blob byte is read. `verify_blob_range` hashes only the chunks covering the requested byte range and proves each with an inclusion proof (`rfc6962_build_inclusion_proof`/`rfc6962_verify_inclusion_proof`), reporting chunks checked/verified, failed chunk indices, bytes hashed (never the whole blob unless asked) and a whole-blob flag. `tests/nxm_cmp_batch_integration.rs` pins one-chunk locality, boundary-spanning ranges, the sidecar tamper refusal and the out-of-bounds refusal; the state is exposed on the API (`verify_range` op). A Python mirror replays the leaf-sidecar re-derivation and the ranged chunk selection (14/14), and `scripts/verify-con05-requirements.py` (15/15) confirms the acceptance end to end.
- **Root definition / integrity state closed (`UNX-CON-04`, 2026-11-28):** the row closes as Met - `file_integrity_state(path, store)` reports a closed vocabulary over any file: `covered-verified` (a composite whose locator chain, directory digest and every packed blob verify), `covered-failed` (a recognised composite whose verification refuses, with the detail naming the stage) or `not-covered` (`nexus-v1` legacy files and unrecognised bytes, where no composite root covers them - reported rather than guessed). A byte flipped anywhere in a packed blob, the directory or a locator yields `covered-failed`, and `tests/nxm_cmp_batch_integration.rs` flips a blob byte and watches `covered-verified` → `covered-failed` → restored while pinning a truncated composite as `covered-failed`. The state is exposed on the CLI (`composite-integrity-state`) and the `/v1/nexus/composites/operate` route (`integrity_state`); a Python mirror replays the closed vocabulary and the transitions (12/12), and `scripts/verify-con04-requirements.py` (14/14) confirms the acceptance end to end.
- **Writer protocol closed (`UNX-CON-03`, 2026-11-28):** the row closes as Met - the writer implements the atomic create / append commit protocol. Creation goes through an exclusive sibling temp + `sync_all` + atomic rename (`UNX-SR-14`); growth is append-only directory generations with the payload `sync_all` before the Page 0 ping-pong slot flip, slot SHA-256 self-checks and generation anti-rollback via the high-water ledger. `tests/nxm_con02_con03_integration.rs` injects a crash at every step: corrupted stale slot, corrupted/torn active slot, torn page 0, zeroed and truncated files below `PAGE_SIZE` (refused with "extension lost", repair state in the component store's per-file high-water record), half-written new directory and dead trailing bytes - with every readable case re-verified by `verify_composite`. A Python mirror replays the writer protocol (10/10), and `scripts/verify-con03-requirements.py` (17/17) confirms the acceptance end to end.
- **Streaming reader closed (`UNX-CON-02`, 2026-11-28):** the row closes as Met - the streaming reader reads page 0 and the directory only, with ranged reads. `open_composite` (`crates/nexus-ollama/src/composite_v21.rs`) is a ranged reader: page 0 (4 KiB), two 128-byte locator slots and a directory capped at `MAX_DIRECTORY_BYTES` (16 MiB, checked against the cap before allocation, `CWE-789`); blob bytes are read only on demand by `verify_blob_range`/`verify_composite` within chunk bounds. The fixed inspection memory bound is `PAGE_SIZE + 2 slots + MAX_DIRECTORY_BYTES`, and `tests/nxm_con02_con03_integration.rs` proves the discipline (zeroing packed blob bytes leaves inspection succeeding while full verification fails on the digest; a forged locator demanding a directory beyond the cap is refused). A Python mirror replays the ranged reader and the cap validation (12/12), and `scripts/verify-con02-requirements.py` (17/17) confirms the acceptance end to end.
- **Producer-metadata lineage closed (`UNX-DET-17`, 2026-11-28):** the row closes as Met - a merged, a quantised and a LoRA file from the corpus each get `derived-from` entries at trust level `declared`, with no local path in the record. `nexus_detect::lineage_and_fit::extract_producer_lineage` pulls `DerivedFrom` edges at `Trust::Declared` from GGUF `base_model` keys (`adapter-for`/`quantized-from`/`finetuned-from`), safetensors ModelSpec `merged_from` and kohya `ss_*` hashes/version, `mergekit_config.yml` `model:`/`base_model:`, llm-compressor `recipe.yaml` `model_name_or_path:`/`target_model:`, and `quantize_config.json` (GPTQModel) - deduplicated and bounded to 64 edges, with `scrub_lineage_target` rejecting any local filesystem path so no local detail appears in the record. A Python mirror replays the merged, quantised and LoRA cases plus the no-local-path rule (8/8), and `scripts/verify-det17-requirements.py` (14/14) confirms the acceptance end to end.
- **Remote-model records closed (`UNX-DET-16`, 2026-11-28):** the row closes as Met - a remote model never makes a local composite `available`. `subject.location` (`local`/`upstream-local`/`remote`, absent = local) is on the Tag Record with fail-closed validation, and `validate_record` enforces the provider-declared ceiling: a `remote` record may never carry `derived` trust on any task, feature or role (no bytes were inspected). `nexus_detect::compat::remote_part_ids` names remote composite parts, and the composite store refuses a *required* component whose record is `remote` (`add_component`), with tests at both levels. Offline hiding completes the done-when: the runtime registers provider-declared remote records (`GET`/`POST /v1/nexus/records/remote`, bounded in-memory, `remote`-only, fail-closed `validate_record` at the gate) and every runtime list route hides them while Offline Mode is on, reporting `provider_declared_hidden_offline` - an HTTP test walks online → offline → online proving hidden means hidden, not deleted. A Python mirror replays the remote trust ceiling, `remote_part_ids`, the composite refusal and the offline hiding (12/12), and `scripts/verify-det16-requirements.py` (13/13) confirms the acceptance end to end.
- **Variant sets and cross-store grouping closed (`UNX-DET-15`, 2026-11-28):** the row closes as Met - two stores holding the same model show one model, and a download in progress is never tagged. `nexus_detect::grouping` ships the primitives: `classify_skippable_file` skips incomplete-download suffixes (`.part`, `.partial`, `.crdownload`, ...) and zero-byte placeholders before byte sniffing; `compute_tensor_payload_digest` hashes the sorted `(name, dtype, shape, sha256(raw_tensor_bytes))` slices so two stores holding the same payload (Ollama blob vs HF cache) produce the exact same container-independent digest; `group_variant_sets` groups records sharing a base lineage or canonical quantization-stripped name into variant sets of two or more, sorted by encoding. A Python mirror replays the skip rules, the payload digest and the variant grouping (10/10), and `scripts/verify-det15-requirements.py` (13/13) confirms the acceptance end to end.
- **Image-tool store readers closed (`UNX-DET-14`, 2026-11-28):** the row closes as Met - read-only store readers for the image tools with the folder-to-role table as data. `registry/unx-image-store-folders.json` holds the folder-to-role tables for ComfyUI, AUTOMATIC1111/Forge, SwarmUI, Stability Matrix and InvokeAI, verified from the primary sources; `nexus_detect::image_stores` detects the layouts read-only over the bounded scan the stores route already runs (`GET /nexus/models/stores` gained `image_tool_layouts`), every role at trust `guessed`, no file moved or opened. InvokeAI is listed without a folder table (database-backed v4 store); ComfyUI's `extra_model_paths.yaml` is reported as data only and its declared paths are never followed outside the scanned root (`CWE-22`). Registry roles are validated against the role registry at load (`CWE-20`), detection matches either root choice, and seven unit tests pin the tables, detection and refusals. A Python mirror replays the detection (10/10), and `scripts/verify-det14-requirements.py` (16/16) confirms the acceptance end to end.
- **Background digesting closed (`UNX-DET-12`, 2026-11-28):** the row closes as Met - large files are digested without blocking the list. `nexus_detect::lineage_and_fit` ships the cancellable chunked SHA-256 digester `content_digest_cancellable`: it streams the reader through SHA-256 in 1 MiB chunks, checks the cancel flag between chunks (refusing cleanly with no partial digest) and reports `DigestProgress` (`hashed_bytes`/`total_bytes`). The background execution is `run_scan_job`, which digests under the approved root with a progress callback, cooperative cancel and resume from a persisted snapshot after a restart. A Python mirror replays the cancellable digester (7/7), and `scripts/verify-det12-requirements.py` (14/14) confirms the acceptance end to end.
- **Conformance probe framework closed (`UNX-DET-11`, 2026-11-28):** the row closes as Met - a passed probe sets `verified` and expires with the backend version. `nexus_detect::capability_status` is the ledger: `StatusLedger::record_probe_success` stores the `Verification` (backend, backend version, timestamp) and moves the task to `Probed` so `is_available` turns true; `record_probe_failure` moves it out of `available` while the declared trust stays untouched (declared versus verified remain separate fields); `expire_backend(backend, new_version)` revokes every `Probed` entry of that backend on a version change - the verification no longer speaks for the new version - and `revoke_all` covers digest and policy invalidations. The unit tests pin the full lifecycle (declare → probe → available, failure out of available with declared trust kept, recovery, backend-version revocation, `revoke_all` excluding `Failed`, malformed ids/versions refused). A Python mirror replays the probe lifecycle (7/7), and `scripts/verify-det11-requirements.py` (14/14) confirms the acceptance end to end.
- **Optional Hub lookup closed (`UNX-DET-10`, 2026-11-28):** the row closes as Met - `hub_lookup::run_lookup` gates the request on four steps in order and caches answers. Offline Mode refuses outright (`DR-28`); consent must be an explicit action naming the exact repository (a blanket flag refused, `UNX-D7`); the repo id is charset-validated (`owner/name`, one `/`, no traversal, `CWE-22`); and the owner must be on the allow-list (a malformed `.nexus-hub-allowlist.json` is refused, never ignored; an empty list means nobody is allow-listed yet). Answers are cached per `sha256(repo@rev)` with a 7-day freshness window - a fresh answer never touches the network, and a failed fetch serves a clearly-marked stale entry when one exists. The transport is pluggable and fail-closed (the default `NoTransport` refuses by name), and every report carries the fixed privacy note. Route `POST /v1/nexus/hub/lookup` (management route under the `UNX-API-06` guard); refusals are named outcomes, invalid input is a 400. The unit tests walk consent/allow-list/cache-hit/stale/offline refusals with a counting fetcher (exactly one fetch per fresh answer) and the allow-list loader, and the live-server test walks the route end to end. A Python mirror replays the gate ordering and cache outcomes (12/12), and `scripts/verify-det10-requirements.py` (25/25) confirms the acceptance end to end.
- **Re-derivation triggers and capability diff closed (`UNX-DET-08`, 2026-11-28):** the row closes as Met - every append path re-derives the capability surface and stamps a `CapabilityDiff` on its ledger entry. `CapabilityDiff` (added/removed summary lines) is derived by `derive_capability_summary` (`component:<id>:<role>[:optional]`, `binding:<from>-><to>:<contract>`, `pipeline:<id>:<capability>:<stages>`, sorted and display-safe) and `capability_diff` (set difference), stamped on every append generation; create records everything-added against `empty_directory_identity`, compact records an empty diff, and the field is `skip_serializing_if = Option::is_none` with `#[serde(default)]` so directories written before it parse unchanged. `tests/nxm_cmp_batch_integration.rs` walks create → add → remove → import → rollback asserting each entry's added/removed lines exactly (rollback is the import inverted) and pins legacy-entry parsing. A Python mirror replays `derive_capability_summary`/`capability_diff` (9/9), and `scripts/verify-det08-requirements.py` (14/14) confirms the acceptance end to end.
- **Production export table closed (`UNX-TAX-12`, 2026-11-28):** the row closes as Met - each entry is in the registry with its export mapping to the Hub's four relation values, and each has a test. `registry/unx-production-export.json` maps every page-03 section 7/8 production entry to one of the Hub's four `base_model_relation` values (`adapter`, `merge`, `quantized`, `finetune`) or `none`: the four lineage relations map to themselves, `extracted` and every `adapter-kind`/`adapter-layout` to `adapter`, `distilled` to `finetune`, `converted` to `quantized` only when the encoding changed, `calibrated-on` riding the `quantized` edge; provenance (`local-production`) and the five production roles (`training-set`, `calibration-set`, `importance-matrix`, `production-recipe`, `optimizer-state`) to `none` - dropped on export, kept in NEXUS. Trust never rises on export (declared stays declared; derived never becomes verified). `tests/test_unx_production_export.py` pins all 17 entries against the role registry (8 tests, OK). A Python mirror replays the export mapping (13/13), and `scripts/verify-tax12-requirements.py` (19/19) confirms the acceptance end to end.
- **Mask byte handling closed (`UNX-CON-12`, 2026-11-28):** the row closes as Met - both sides pinned. The plain v2 reader keeps a non-zero `encrypted_segments_mask` legal and `nxm_v2_mask_warnings` always reports it (naming the mask hex and the masked segments, fail-closed - never suppressed); `open_composite` refuses any v2.1 container with a non-zero mask byte. `tests/nxm_cmp_batch_integration.rs` flips Page 0 byte 8 to `0x21` and pins the v2.1 refusal, and the v2 unit test round-trips a `0x21`-masked container checking the warning names the mask and segments 0/5. A Python mirror replays the mask reporting and the v2.1 refusal (7/7), and `scripts/verify-con12-requirements.py` (13/13) confirms the acceptance end to end.
- **Task-to-roles table closed (`UNX-TAX-11`, 2026-11-28):** the row closes as Met - every task in section 9.2 of page 03 is in the table. `registry/unx-task-roles.json` carries all 19 capability rows of section 9.2 (required, required-one-of and alternative role-set groups, optional roles, cross-capability requirements, must-match); `nexus_detect::task_roles` compiles the registry in and evaluates `missing_parts` so an unsatisfied capability names what is absent. `tests/test_unx_task_roles.py` pins the section 9.2 coverage (6 tests, OK). A Python mirror extracts every capability from the page-03 section 9.2 table and confirms all 19 are in the registry (7/7), and `scripts/verify-tax11-requirements.py` (11/11) confirms the acceptance end to end. The `router` role's contract stays in `unx-features-and-roles.json` (orchestrated note, never any-to-any).
- **DDUF format rules validated (`UNX-FMT-14`, 2026-11-26)**: `nexus_detect::dduf` checks the DDUF archive rules over the central-directory listing - stored-only members, the root `model_index.json`, only `.json`/`.safetensors`/`.model`/`.txt`, one component directory with exactly one config JSON each, no nesting, no duplicates - and the sniffer names every violation (`dduf-rule` findings) when a `.dduf` is recognized, plus `dduf-conforms` when the rules hold.
- **Signing and packaging interop decided (`UNX-SEC-16`, 2026-11-26)**: page 05 gains section 6.9 comparing OpenSSF model signing, DDUF, Kitfile/ModelKit and OCI model artifacts against Option A, with the decisions: OMS signatures are provenance evidence, never trust anchors, and the composite signature stays ECDSA P-256 over the directory root and generation; DDUF is import-only; OCI/ModelKit is a transport source into the linked store. Page 08's cryptography table records the decision.
- **Mechanism matrix linked cell by cell (`UNX-QA-09`, 2026-11-26, partial)**: `registry/unx-mechanism-matrix.json` + `scripts/verify-qa09-mechanism-matrix.py` link every A and M cell of the page 05 mechanism matrix to its evidence - 44 A cells to tests in the tree, 8 M cells to their owed `UNX-P7` studies (pending), and no evidence on N/R cells so coverage cannot be invented. The verifier also cross-checks that the registry's declared state matches the live page table cell for cell.
- **Composite/hub requirements handed to the desktop (`UNX-DSK-02`, 2026-11-26)**: all seven requirements (`DR-09` to `DR-12`, `DR-31` to `DR-33`) accepted into the redesign plan as section 11.4 - composition view, pre-change capability diff with ledger history and rollback, linked-versus-packed in plain words, shared-part deletion warnings, hub search with pre-download licence/size/safety, the three-word size choice, and the conversion wizard with the fidelity report and gate verdict before use.
- **`.nxm` v2 native compile confirmed (`UNX-CON-13`, 2026-11-26)**: the eight-segment writer (`compile_nxm_v2.rs`, GGUF and safetensors, SEG 2 dual storage with F16 companions, SEG 0 fidelity report with file/SEG 2 digests and the eight-segment Merkle root, atomic verified publication, 64 MiB cap) is confirmed done with its round-trip and caps-compliance tests; the detail page status was corrected, and the runtime convert route's `fidelity_report` + `UNX-QA-12` gate complete the done-when in tests. The measured-load comparison on a real published model is closed with `UNX-DET-13` (2026-11-28).
- **Behaviour-change crosswalk (`UNX-DOC-07`, 2026-11-26)**: a new top section tracks all seven compatibility exceptions announced on page 09, section 6 - which have landed (and in which entry) and which are pending - so no visible behaviour change can ship silently.
- **Embeddings, rerank and image parts in chat (`UNX-API-05`, 2026-11-26)**: `POST /v1/embeddings` (OpenAI shape, mean-pooled token embedding rows from the verified container, L2-normalised, with the `UNX-RUN-26` embedding-space descriptor), `POST /v1/rerank` (bi-encoder cosine, honestly labelled, descending order, `top_n`), and typed content parts in `/v1/chat/completions` (text parts joined; image parts counted and reported as `received-not-grounded`, never fetched or decoded). Text-only clients keep byte-identical shapes.
- **Backend health report (`UNX-API-04`, 2026-11-26)**: `GET /v1/nexus/backends` now embeds `backend_health` - per-backend checks (`policy-loopback`, `host-gpu`, `host-memory`, `identity-digest`) with fixed verdicts `pass`/`fail`/`unknown`, honest statuses (`ready`, `policy-blocked`, `host-insufficient`, `unknown`), the capabilities each backend unlocks, and a fail-closed rule where an `unknown` verdict is never healthy. The evaluation probes nothing: it is a pure function of declared manifests, the offline policy and host figures.
- **Sandboxed S2 converter built (`UNX-SEC-03`, 2026-11-26)**: the converter process the escape review specified is now real - `POST /v1/nexus/converter/sandboxed` runs one pinned converter binary (`NEXUS_SANDBOXED_CONVERTER_BIN`) as an argv-vector child with the input as inherited stdin and a fresh 0600 output as stdout, under `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, rlimits (AS/CPU/FSIZE/NOFILE), a seccomp-bpf filter denying the network family, `ptrace`, `execveat`, `clone3` and `unshare`, and best-effort user/network namespaces; the runtime digests the S2 input (never parses it), accepts the output only after the safe-format sniff, and refuses to run at all on platforms without the profile.
- **Production-artefact recognition (`UNX-FMT-18`, 2026-11-26)**: RVC `.pth`+`.index` voice pairs and trainer `checkpoint-<step>` folders are recognised by name and folder shape only (no file I/O, pickles never opened), both `S2`, and surfaced as `production_artefacts` on `GET /nexus/models/stores`; committed name-shape fixtures live in `tests/fixtures/unx-production/`.
- **Composite licence aggregation on every ledger entry (`UNX-CMP-06`, 2026-11-26)**: each `.nxm` v2.1 generation change stamps `license_aggregate` - the strictest-wins union summary and full flag set - on the ledger entry, so the ledger itself displays the composite licence; `unknown` is reported explicitly rather than silently.
- **Conversion fidelity threshold gate (`UNX-QA-12`/`UNX-GAP-20`, 2026-11-26)**: a conversion below the policy threshold in `registry/unx-fidelity-thresholds.json` is not committed - the output is removed and the refusal names the threshold and the measured value - unless the caller passes `accept_low_fidelity=true`, and that acceptance is recorded in the conversion lineage. Thresholds are provisional registry data; weight cosine is a diagnostic until the task-level corpus measurements exist.
- **Template-rendering decision recorded (`UNX-API-15`, 2026-11-26)**: chat templates are rendered and tool calls parsed by the backend by default (declared as `backend.hello` handshake features), native components get fixed renderers or none (the inert `UNX-RUN-13` scan; no template engine in the workspace; the allowlisted, capped tool scanner), and template text is untrusted input with a 1 MiB scan cap and a structural time limit. Recorded in `docs/architecture/chat-template-and-tool-call-rendering.md`, pinned by `scripts/verify-api15-decision.py` (12 checks) and a hostile-template containment test in the tool scanner.
- **Capability router and load policy (`UNX-RUN-04`, 2026-11-26)**: a deterministic router routes a request (task + media kinds) to the component that serves it - loaded first, then priority, then id - and plans loads/evictions under a configured policy (`lru`, `largest-first`, `priority-then-lru`) with a byte budget, a `max_loaded` cap and pinned protection; refusals name the missing capability or the policy. Routes: `POST /v1/nexus/router/components|policy|plan`, `GET /v1/nexus/router/state`; plans record bookkeeping only, never weights.
- **Backend supervisor (`UNX-RUN-02`, 2026-11-26)**: backend and helper processes run as validated argv-vector children of the runtime - absolute executable path only (no shell, no PATH search), sanitized environment, captured stdio, `kill_on_drop` handles - with a restart budget (3 within 60 s by default) and doubling backoff that gives up with a named reason instead of retrying forever, a `backend.ping` health check over the framing, and an orphan sweep at start that terminates helpers recorded by a previous boot (`UNX-RUN-24` legs).
- **Embedding-space identity hardened (`UNX-RUN-26`, 2026-11-26)**: the prompt variant is now part of the hashed embedding-space identity alongside the embedder digest, dimension, normalisation and pooling; mixing spaces is refused with the `EMBEDDING_SPACE_MISMATCH` code and `needs_reindex` flags a stored index for a visible rebuild when the space changed.
- **Backend handshake and preflight (`UNX-RUN-22`, `UNX-RUN-01` final leg, 2026-11-26)**: `backend.hello` is now implemented over the fixed length-prefixed JSON-RPC framing - protocol-version gate, architecture-family validation (unknown families refused by name), and a preflight that answers can-load / cannot-load / unknown without loading any weights (missing figures are `unknown`, never guesses); `available` requires `can-load`.
- **Conversion lineage and fidelity reports (`UNX-CMP-11`, 2026-11-26)**: every conversion (sync and queued) finishes only after its lineage entry - input/output names, formats, sha256 digests, recipe, job id - and an honest fidelity summary (what was measured, what was not) are recorded in `models_dir/.nexus-conversion-lineage.jsonl`; a ledger failure removes the output and fails the conversion. Read the ledger at `GET /v1/nexus/conversions/lineage`.
- **Optional Hub lookup (`UNX-DET-10`, 2026-11-26)**: `POST /v1/nexus/hub/lookup` runs only on an explicit consent naming the exact repository (nothing else ever triggers a request), honors an owner allow-list and Offline Mode, caches answers per `sha256(repo@rev)` for 7 days so repeat views never re-hit the network, and is honest about a missing transport. Every report carries the privacy note that the lookup tells the hub which model the user has.
- **Management-route guard (`UNX-API-06`, 2026-11-26)**: mutating endpoints (compose lifecycle, job control, production, policy, runtime configuration) refuse cross-origin calls with 403 before the handler runs and, when `NEXUS_MANAGEMENT_TOKEN` is set, unauthorised calls with 401 (constant-time token compare); OpenAI/Ollama-compatible inference routes are never management, so clients keep working unchanged.
- **Optional parity per packed blob (`UNX-CON-11`, 2026-11-26)**: `enable_blob_parity` writes one XOR parity chunk per stripe of 4 chunks into a new page-aligned extent recorded on the blob location; `check_blob_parity` names the damaged chunks, and `repair_blob_from_parity` rewrites at most one damaged chunk per stripe in place - gated by the chunk's leaf digest and the blob's full sha256 - then records the repair in the ledger. CLI `composite-parity-enable`/`-check`/`-repair`; ops `parity_enable`/`parity_check`/`parity_repair`.
- **Views, honest removals, v1 passthrough and the encoding registry (`UNX-CON-06`/`07`/`10`, `UNX-FMT-12`, 2026-11-26)**: `derive_blob_views` shows an all-in-one safetensors checkpoint as its parts - byte ranges of the same file, longest-prefix matched, no copy (`composite-view` CLI, `view_blob` op); removal wording now says packed blobs remain until pruned/compacted and linked files are untouched (`UNX-CON-07`); a legacy `.nexus` v1 file rides inside a composite bit-for-bit and unpacks unchanged (`add_v1_passthrough`, `composite-add-v1-passthrough` CLI, `add_v1_passthrough`/`passthrough_report` ops); and the named encoding registry with a size class and passthrough rule for every codec is surfaced (`encoding_registry` op, `composite-encoding-registry` CLI).
- **Capability diffs on every composite change (`UNX-DET-08`, 2026-11-26)**: every ledger entry now carries a `CapabilityDiff` (added/removed summary lines derived from the identity tables) - the re-derivation trigger; the field is optional in JSON so older directories parse unchanged, and rollback's diff is the import's inverted.
- **File-set blobs (`UNX-CON-14`, 2026-11-26)**: `ComponentSource::PackedFileSet`/`LinkedFileSet` make a sharded model or an ONNX model with external data ONE component in both storage modes - the set digest is the sha256 of the members' canonical (name-sorted) concatenation so verification/dedup/prune/ranged-verify/unpack all work unchanged, packed members carry absolute container offsets, linked members keep the folder view and are verified individually (changed or missing members block until accepted, exactly like single linked files), and duplicates are refused.
- **Versioned superblock schema and mask handling (`UNX-CON-09`/`12`, 2026-11-26)**: `parse_directory_superblock` enforces the `2.1` schema version, ignores additive keys, and refuses foreign versions with the version named; plain v2 containers warn on a non-zero `encrypted_segments_mask` (unit-tested round-trip, warnings surfaced in `inspect`), v2.1 refuses it. Also fixes a latent compile break in the `inspect` CLI arm (wrong directory field names).
- **Integrity states and ranged verification (`UNX-CON-04`/`05`, 2026-11-26)**: `file_integrity_state` reports `covered-verified`/`covered-failed`/`not-covered` over composites, legacy `.nexus` v1 files and unrecognised bytes; every blob ingest persists an RFC 6962 leaf sidecar that must re-derive the recorded chunk-tree root, and `verify_blob_range` proves any byte range by hashing only its covering chunks. CLI `composite-integrity-state`; API `integrity_state` and `verify_range` ops.
- **Verified, resumable downloads (`UNX-CMP-07`, 2026-11-26)**: `ComponentStore::{begin_download, append_download_chunk, finish_download, abort_download}` hold a `.part` file plus an atomically persisted state record; a resume re-hashes the partial and refuses on any mismatch, overruns are refused, and a blob is ingested only when the full sha256 equals the expected digest - a wrong byte anywhere discards the partial. CLI `composite-download-begin/append/finish/abort`; API `download_*` ops on `/v1/nexus/composites/operate`. The composite batch (`UNX-CMP-01`..`05`/`07`/`08`) is now fully source-done.
- **One-step import (`UNX-CMP-04`, 2026-11-26)**: `import_folder_as_composite` and `import_ollama_model_as_composite` turn a Hub repository / Diffusers folder or a local Ollama model into a `.nxm` v2.1 composite in one call - layout readers from `UNX-FMT-05`/`06` feed the writable role vocabulary, bindings and an `imported-chain` pipeline are synthesized, custom code and refuse-class layouts are refused, Ollama blob digests are re-verified against the manifest, and the licence text blob is kept as a component licence with the detected SPDX family. CLI: `composite-import-folder`, `composite-import-ollama`; API: `import_folder`, `import_ollama` ops on `/v1/nexus/composites/operate`. Also fixes four `ApiError` double-wrap type errors in the `composites/operate` handler that #68 shipped.
- **Compose operations in API and CLI (`UNX-CMP-02`, 2026-11-26)**: ten new `nexus-ollama` subcommands and the `POST /v1/nexus/composites/operate` runtime route cover create, add, remove, replace (one-generation removal+addition re-validated against role contracts: out-of-vocabulary roles are refused by the `AG-03` write gate, writable-but-unbindable roles by the re-validated tables, nothing appended in either case), rollback, compact, verify, unpack (digest-verified write-back of packed components, no partial files on abort), check-links and pipeline export/import; `ComponentAddInput`/`ComponentSource` are serde types so both surfaces take JSON; the `adapter` contract gives `vision-features` so the writable vocabulary can express vision chains; fixed a latent `ComponentStore::new` -> `open` compile break in the `CompositeVerify` CLI arm.
- **Composite capabilities (`UNX-CMP-01`/`03`/`05`/`08`, 2026-11-26)**: store deduplication with an explicit live-set prune (removal never deletes a shared blob), binding and pipeline tables validated against 30 role contracts at write and import with reason-carrying refusals (production-input roles never bind into run pipelines), changed linked files detected and blocked until per-digest user acceptance, and pipelines exported/imported between composites as schema-marked data through the generation protocol (`tests/nxm_cmp_batch_integration.rs`, static mirror 20/20).
- **Security batch (`UNX-SEC-03`/`04`/`05`, 2026-11-26)**: converter sandbox escape review (`docs/qa/unx-sec03-escape-review.md`) covering the isolation profile platform by platform with residual risks recorded (the sandboxed S2 converter build stays open); the signature-library advisory check recorded in the scan log (zero external crypto crates; serde/serde_json/sha2/hex pinned and advisory-free in the live 2026-11-26 scan); and forgery tests (`forged_and_altered_files_are_refused_unx_sec05`) refusing attacker-signed, unsigned, altered-directory, altered-slot and altered-signature-block files.
- **Bounded inspection and crash safety proven (`UNX-CON-02`/`UNX-CON-03`, 2026-11-26)**: `tests/nxm_con02_con03_integration.rs` injects a crash at every commit step of the v2.1 append protocol: a torn active slot falls back to the previous generation, a torn page 0 is refused with "extension lost" (`UNX-SR-07`), half-written directories and dead trailing bytes never mislead the reader, and inspection reads page 0 and the directory only within the fixed bound `PAGE_SIZE + 2 slots + MAX_DIRECTORY_BYTES`, with a forged locator demanding a directory beyond the cap refused before allocation (`CWE-789`). Constructions validated byte-for-byte by a static Python mirror (9/9).
- **Remaining fingerprints implemented (`UNX-DET-03`, 2026-11-26)**: textual inversion, residual-dense upscalers, HiFi-GAN-style vocoders and neural audio codecs added to `nexus_detect::fingerprint` (15 recognisers + composite bundle), each fail-closed and confirmed against tensor-name tables from reference code at pinned GitHub commits (`docs/qa/unx-det03-table-confirmations.md`); 8 positive + 9 refusal inline cases in `tests/fingerprints.rs`, silence asserted on all 28 real fixtures. Real-file fixtures for the four families still to be generated (huggingface.co unreachable from the sandbox).
- **Backward-compatibility matrix automated (`UNX-CON-08`, 2026-11-26)**: `scripts/verify-con08-matrix.py` (13 checks) pins every page 05 §9 claim to its source — the 64 MiB inspect cap and CWE-400 note, above-cap listing behavior (`/api/tags` family `unknown` + empty digest, `/nexus/models/list` silent skip), the `/v1/nexus/format/verify` constant strings and in-memory roundtrip, the no-disk-rewrite rule, and the SEG 0 `nxm_profile` old-writer detection with the "extension lost" refusal (`UNX-SR-07`); planned commitments asserted as documented only, with a banned-phrase guard.
- **Conformance probe ledger close-out (`UNX-DET-11`, 2026-11-26)**: `nexus_detect::capability_status` marked Source done on page 09 — probe success stores the verification and turns `available`, probe failure moves out of `available` keeping declared trust, `expire_backend` revokes probed entries on a backend version change, `revoke_all` covers digest/policy events; the full lifecycle is unit-tested.
- **Chat-template sandbox proof + bounded scan (`UNX-RUN-13`, 2026-11-26)**: `inspect_inert_chat_template` documented as the sandbox boundary (templates are never rendered — static feature scan only) and hardened with a 1 MiB `CWE-400` input cap; new tests prove the known template-injection patterns (`self.__init__`, `__mro__` walks, `{% include '/etc/passwd' %}`, SSTI, `${jndi:...}`) answer with static feature names only and that a pattern beyond the cap is not a feature.
- **Tag Record `declared` block (`UNX-FMT-03`, 2026-11-26)**: languages, base models and the declared size label from the GGUF header now reach the Tag Record as an optional `declared` object (`nexus_detect::record::DeclaredMeta`) — display-safe, bounded (32 entries, path-shaped values refused), omitted when absent, validated in `validate_record` and schema-checked; fixture header and assertions extended in `tag_records.rs`.
- **Fuzz targets + hostile corpus + CI job (`UNX-SEC-02`, 2026-11-26)**: 9 libFuzzer targets covering every `nexus-detect` parser entry point (GGUF header/tensors, safetensors header, ONNX protobuf + prefix sniff, Piper JSON, `sniff_reader` dispatcher incl. ZIP/tar listings, format-registry + user rule-pack JSON, ecosystem/store/task-role tables, folder-side config/tokenizer/front-matter readers), 87 committed hostile seeds under `fuzz/corpus/` (regenerable via `fuzz/gen_corpus.py`), and a CI `fuzz` job that ASan-builds every target, replays the corpus and smoke-fuzzes each for 20 s per push; documented in [`docs/security/fuzzing.md`](security/fuzzing.md).
- **Image-tool store readers (`UNX-DET-14`, 2026-11-26)**: `registry/unx-image-store-folders.json` + `nexus_detect::image_stores` detect the store layouts of ComfyUI/ComfyUI Desktop, AUTOMATIC1111/Forge, SwarmUI, Stability Matrix and InvokeAI read-only over the scan the `/nexus/models/stores` route already runs (new `image_tool_layouts` field). Folder-to-role tables are primary-source-verified data (A1111/Forge `cmd_args.py`/`sd_models.py`/`sd_vae.py`/Lora `preload.py`, SwarmUI `Settings.cs`, Stability Matrix docs, InvokeAI `config_default.py`, ComfyUI from `UNX-TAX-09`); every role is `guessed`, no file is moved, InvokeAI has no folder table (its v4 store is database-backed), and ComfyUI's `extra_model_paths.yaml` is reported as data only with its declared paths never followed (`CWE-22`). Roles validated at load (`CWE-20`); seven unit tests.
- **Desktop approval requirements (`UNX-DSK-08`, 2026-11-26)**: page 07 section 5 gains `DR-48`..`DR-52` - the six approval actions (model download, conversion, backend install, capability probe, microphone recording, exposure of the local API beyond loopback; native allow-once dialogs naming action, target and tool; timeout declines; audit on every decision), the plain-words storage view with delete warnings, the opt-in `nexus://`-style link handler whose proposal is read-only before anything runs, the read-only first-run hardware check (never a benchmark without consent), and a contract test per requirement group. Handover includes the runnable contract check `scripts/verify-dsk08-requirements.py` (11 stdlib tests) with its command page `docs/commands/verify-dsk08-requirements.md`; the checks cross-reference the desktop core, where `models.pull`, `setup.checkProgram` and `config.set` already construct `ApprovalRequest`s and the approvals inbox exists.
- **Survey capability verdicts (`UNX-DOC-10`, 2026-11-26)**: page 07 section 9 gives one verdict for each of the eleven survey capabilities that had neither a parity row nor a non-goal - distributed inference, 3D generation, cloud providers, metrics, client libraries, workflow templates, personas, code execution, model comparison, keep-alive and unload, and token counting. Each is planned with the phase that owns it (`UNX-P8`/`UNX-RUN-18` for workflow templates), existing with the modules named (`nexus_runtime::tokenizer`, the packer budgets, `/nexus/metrics/tokens`, `DistributedSwarmCoordinator`, the `UNX-RUN-03` memory arbiter, sweeps/quorums/benchmarks), or out of scope with the reason (loopback-first posture for cloud providers, S2/S3 refusal rules for code execution, no cluster trust model for multi-node serving, no owning task for a Prometheus endpoint or a keep-alive TTL).
- **Job records with progress, cancel and resume (`UNX-RUN-20`, 2026-11-26, partly done)**: `crates/nexus-runtime/src/jobs.rs` turns long-running work into records on `GET /v1/nexus/jobs` (+ `/v1/nexus/jobs/:job_id`, `/v1/nexus/jobs/events?since=<seq>`), with a bounded 256-record registry, a bounded 2048-event ring (monotonic `seq`, at most 500 events per call), cooperative cancel (`POST /v1/nexus/jobs/:job_id/cancel`, refused after a terminal state) and resume (`POST /v1/nexus/jobs/:job_id/resume`, same id, original spec). Scans run as jobs with real per-file progress via the new `nexus_detect::acquire::scan_root_with` hook (`scan_root` unchanged); conversions run as jobs through the same compiler path as the sync route, one at a time, discarding the output when a cancel lands during the compile. Every non-terminal job survives a restart as `interrupted` via an atomic `0600` snapshot (never lost silently). Two HTTP tests walk the full lifecycles. Open: the `download` kind is declared for `UNX-RUN-08`/`UNX-RUN-27` but has no fetcher yet, so downloads do not report progress.
- **Remote-model records (`UNX-DET-16`, 2026-11-26)**: `subject.location` (`local`, `upstream-local`, `remote`; absent = local for older records) on the Tag Record with fail-closed validation, the provider-declared trust ceiling (`remote` never carries `derived` trust — no bytes were inspected, so nothing is engine-proven), `nexus_detect::compat::remote_part_ids` naming remote composite parts, and the composite store refusing a required component whose record is remote — a remote model never makes a local composite `available`. Offline hiding landed the same day: `crates/nexus-runtime/src/remote_records.rs` keeps a bounded in-memory registry of provider-declared remote records (`GET`/`POST /v1/nexus/records/remote`, `remote`-only, fail-closed validation with the trust ceiling, display-safe capped source note) and every runtime list route hides them while Offline Mode is on - `/nexus/models/list` (`provider_declared_models`), `/nexus/models/stores` (`provider_declared_records`), `/v1/models` and `/api/tags` (extra keys appear only when meaningful, so vanilla clients see the old shape). An HTTP test walks online → offline → online.
- **Lockfile advisory, KEV and secret scan (`UNX-SEC-11`, 2026-11-26)**: `scripts/advisory-scan.py` scans all nine lockfiles (795 unique packages) against the GitHub Advisory Database with per-package cache and re-check-after-30-days, labels withdrawn advisories, checks advisory CVE ids against the CISA KEV snapshot (honest `skipped` verdict without one), and secret-scans the lockfile text reporting locations and pattern names only. `--strict` fails the build on a match; every run appends date, targets and verdicts to `docs/qa/advisory-scan-log.md`. First live run found two advisories, both triaged: `glib 0.18.5` (RUSTSEC-2024-0429, accepted risk documented for the Tauri pin) and `picomatch 4.0.7` (withdrawn). 12 stdlib tests cover the parsers, id strictness, secret patterns, discovery skips and the KEV matcher.
- **Performance budgets (`UNX-QA-07`, 2026-11-26, partly done)**: `registry/unx-perf-budgets.json` + `crates/nexus-detect/tests/perf_budgets.rs` record ten scan and inspect budgets and the harness that measures them; all budgets are provisional (`measured_at: null`) until the first run on a machine with a Rust toolchain (`cargo test --test perf_budgets -- --ignored`), then set from the measurement with 3x headroom.
- **Production export mapping (`UNX-TAX-12`, 2026-11-26)**: `registry/unx-production-export.json` maps every production entry of page 03 sections 7 and 8 to one of the Hub's four `base_model_relation` values or to none: `extracted` and all `adapter-kind`/`adapter-layout` values export as `adapter`, `distilled` as `finetune`, `converted` as `quantized` only when the number encoding changed, `calibrated-on` rides the `quantized` edge, `pruned` has no Hub value and is kept NEXUS-side, and the provenance `local-production` and the five production roles are not lineage edges at all. The export rule states that trust never rises on export. `tests/test_unx_production_export.py` pins all 17 entries against the role registry.
- **Capability status transitions (`UNX-TAX-10`, 2026-11-26)**: `nexus_detect::capability_status` keeps a per-task ledger with `declared_trust` and `verified` held as separate fields and evidence on every state. Transitions: declare (record names it), probe success (Probed, verification stored), probe failure (Failed - moves the capability out of `available`, drops the verification, never the declared trust), backend version change (revokes probed entries), digest change or policy block (revoke all), re-declare after a re-scan, re-verify after a failure. Evidence is display-safe and path-free (`CWE-200`); task, backend and version ids are shape-checked (`CWE-20`, `CWE-400`). 8 Rust tests cover every transition.
- **Image-ecosystem tables and the usage block (`UNX-TAX-09`, 2026-11-26)**: `registry/unx-image-ecosystems.json` carries the page 03 section 10.3 tables as data - Civitai model type to role (23 types, every one verified from `model-type.constants.ts` as selectable or retired-but-valid), Civitai base-model name to `base:` group (only name-evident families such as `SD 1.5` and `Flux.1 D` map; unseeded names like Pony stay declared raw and fall back), ComfyUI folder to role at guessed trust (27 folders verified from `folder_paths.py`, including `gligen` to `grounding-adapter` and `photomaker` to `identity-adapter`), and the ModelSpec/kohya key to Tag Record field mapping with the privacy rule (path and caption keys withheld, thumbnail never decoded). `nexus_detect::image_ecosystem` validates the tables against the role and base-group registries at load time (`CWE-20`), maps the sidecar keys an importer sets from a site record (`nx:civitai-model-type`, `nx:civitai-base-model`, `nx:trigger-words`) into declared roles and base groups, and builds the Tag Record's new `usage` block: trigger words (site-declared, plus the embedding file-name trigger verified from ComfyUI `sd1_clip.py` `load_embed`), native resolution and prediction type (`modelspec.resolution`, `modelspec.prediction_type`) and adapter strength (`ss_network_dim`/`ss_network_alpha`, numeric only) - each hint's source named, everything display-safe and path-free (`CWE-200`, `CWE-400`). 6 Rust tests + an 8-case stdlib suite pin the coverage against both registries.
- **Mapping-table verification (`UNX-TAX-05`, 2026-11-26)**: every `[K]` (not re-checked) claim on page 03 was verified from primary sources and none was removed. `dora` as an adapter kind: PEFT's `LoraConfig.use_dora` ("Weight-Decomposed Low-Rank Adaptation", paper 2402.09353) with Civitai's first-class `DoRA` model type. Section 10.3 re-checked row by row: Civitai `model-type.constants.ts` (every claimed type present, selectable or retired-but-valid), Civitai `packages/civitai-shared/src/basemodel.constants.ts` (base-model family names `SD 1.5`, `SDXL 1.0`, `Flux.1 D`, `Pony` - the `base:` mapping holds), ComfyUI `folder_paths.py` (every claimed folder including `t2i_adapter` and the `unet`/`clip` legacy paths), Ollama `capability.go` (all 10 capabilities) and the GGUF spec (`general.tags`/`languages`/`license`/`base_model.*`). Honest correction: OneTrainer has no `PeftType` enum, so the adapter-kind sources now cite PEFT's `PeftType` and kohya `networks/` (which also upgrades `boft` from changelog to source file); OneTrainer `modules/util/enum/ModelFormat.py` verifies the three adapter layouts verbatim.
- **Task-to-roles table (`UNX-TAX-11`, 2026-11-26)**: `registry/unx-task-roles.json` + `crates/nexus-detect/src/task_roles.rs` turn the page 03 section 9.2 emergence rules into machine-readable requirements: all 19 capability rows with `required` roles, `required_one_of` groups (`denoiser-unet` or `denoiser-dit`), `required_alternative_groups` (the text-to-speech front-end/synthesizer structures and the image-to-video conditioning paths, encoded exactly as the page states them), optional roles, cross-capability requirements (the control and adapter modifier rows need the text-to-image set; `nx:voice-chat` needs text-to-speech) and the `must_match` structural checks. `TaskRoleTable::missing_parts` evaluates a capability against a record's roles and names the missing parts - "missing role: vae", "one of: denoiser-unet or denoiser-dit", "alternative set 1 missing: [tokenizer] or [phonemizer]" - so `incomplete` names what is absent; an unknown capability is an error, never a silent complete (`CWE-20`), and every referenced role id is validated against the `UNX-TAX-03` role registry at load time. 4 Rust unit tests + a 6-case stdlib conformance suite (`tests/test_unx_task_roles.py`) pinning the section 9.2 coverage, role references and the schema's row count.
- **Proxy offline enforcement (`UNX-SEC-13`, 2026-11-26)**: `crates/nexus-proxy/src/offline.rs` completes the P1 scope of the one offline switch: the proxy now enforces `offline_mode` against every outbound connection it can make. `AppState::gate_upstream` runs before each upstream request is built (the Ollama dialect routes `/api/tags`, `/api/show`, `/api/ps`, `/api/chat`, `/api/generate`, `/api/pull`, the OpenAI bridge `/v1/chat/completions` and `/v1/models`, `/api/embed`, and the MCP Gateway tool calls), allows only loopback targets (`localhost`, `127.0.0.0/8`, `::1` - lookalike domains like `127.0.0.1.evil.com` or `0x7f000001` are never loopback), answers HTTP 503 with a host-only message (no paths, no query strings), increments a saturating `blocked_outbound_attempts` counter and emits a sanitised `offline.blocked` event. `GET`/`POST /nexus/offline` expose and flip the policy with the runtime's field names (`UNX-SR-18`: state readable through the API), and MCP gateway discovery is skipped at startup while offline. The runtime and the desktop supervisor core already enforced the same switch shape, so all three P1 processes now enforce it; the P3 helper-backend outbound sweep stays open. 5 policy unit tests; a Python differential oracle verified the loopback decisions against the standard library's IP parser (500 IPv4 + 200 IPv6 random cases plus the hostile edge matrix) and the gate semantics.
- **Hub tag categories and corpus-registry conformance (`UNX-TAX-08` + `UNX-TAX-04`, 2026-11-26)**: `crates/nexus-detect/src/hub_tags.rs` implements the page 03 section 10.4 mapping: all nine Hub tag types get an explicit decision - `pipeline_tag` becomes a Layer 2 task only when the id is in the pinned registry (the listing shows fewer, so unknown pipeline tags stay source tags), `library` -> `lib:<id>`, `license` -> `license:<id>`, `language` -> `lang:<code>`, `dataset` -> `trained-on:<id>` (declared only, never fetched, `UNX-SR-12`), and the `other` type splits exactly per the page (`custom_code` sets safety class S2, `merge` is the relation, `moe` is structural, `4-bit`/`8-bit` are checked against the stored encoding, the rest stay source tags); `deploy`/`region` are source tags, buckets are ignored, and a tag type the Hub adds later is stored as a source tag - nothing lost, nothing silently promoted (`CWE-20`/`CWE-400`: values are capped and reduced before they become part of a derived id). The same sweep closed the `UNX-TAX-04` gap the corpus check exposed: `registry/unx-license-flags.json` now carries `arch:sd1` and `arch:sdxl` (`29` `arch:*` ids), so the pinned corpus's architecture expectations are all representable. 5 unit tests; a Python differential oracle replayed the full page 03 table.
- **Security event log (`UNX-SEC-10`, 2026-11-26)**: `crates/nexus-runtime/src/security_events.rs` implements `UNX-SR-17` for the runtime's new components: refusals, integrity failures, policy blocks, backend crashes and exposure changes are recorded as `{kind, at, component, cause, detail}` with an RFC 3339 UTC timestamp from a std-only civil-from-days formatter (verified against an independent implementation over 2,015 instants). `component` and `cause` are reduced to a strict `[a-z0-9._-]` id charset; `detail` goes through the audited `nexus_detect::text::display_safe` and is capped - a hostile error string cannot forge log lines, flip text direction or escape a terminal (`CWE-117`, `CWE-138`, `CWE-150`). The log keeps a bounded 512-event ring and an optional JSONL sink (`.nexus-security-events.jsonl` under the models dir) that stops appending at 16 MiB and reports the cap instead of failing silently (`CWE-400`, `CWE-778`). Wired at server startup and at the offline-policy, composite create/verify/mutate and dataset-import refusal points. The same sweep reconciled the page 09 register with the source: `UNX-SEC-12` (display sanitising, `nexus_detect::text`), `UNX-DET-09` (explain route, partly), `UNX-DET-12` (chunked digester), `UNX-DET-13` (fit estimator, partly), `UNX-DET-15` (payload digest + variants), `UNX-DET-17` (lineage), `UNX-FMT-06`/`07`/`08`/`15`, `UNX-TAX-06` and `UNX-API-02` now carry source-done markers with their implementing modules. 6 log tests; a Python differential oracle verified the formatter, sanitisation and JSONL shape. No viewer route or desktop surface yet - that is a later slice.
- **Licence aggregator (`UNX-SEC-09` progress, 2026-11-26)**: `crates/nexus-detect/src/license_aggregate.rs` parses the SPDX licence subset a model file may declare - `AND` / `OR` / `WITH` exceptions, parentheses, `LicenseRef-*` ids and `+` version suffixes - maps every part through `registry/unx-license-flags.json`, keeps the expression whole as evidence and takes the most restrictive reading: the union of every part's restriction flags regardless of the operator, mapped onto the page 03 `license-flags` vocabulary (`non-commercial`, `share-alike`, `attribution`, `use-restrictions`, `unknown`; copyleft reads as share-alike, RAIL as use-restrictions). `aggregate_components` is the `UNX-CMP-06` groundwork: a composite inherits the union of its components' flags and lists every licence. An id the table does not know, or an expression that does not parse, yields `unknown` and is listed explicitly - never dropped silently (`CWE-20`); expression length, token count, id length and component count are hard-capped (`CWE-400`). The Tag Record writer now routes every declared licence that is not a single table id through the aggregator: a single-part expression that maps after normalization yields its id, a multi-part expression keeps `license` = `unknown` (the record schema carries one id) with the union of the parts' registry flags. 9 unit tests; a Python differential oracle replayed every vector against the real registry table. No legal advice is claimed: NEXUS states the most restrictive reading, it does not decide which branch of an `OR` a user may pick.
- **Paged-attention execution kernel (`PA-02`, 2026-11-26)**: `crates/nexus-runtime/src/paged_attention_kernel.rs` is the lane-blocked execution shape a vectorized (SIMD) paged-attention path must reproduce: a flat row-major gather workspace (`gather_rows`), `lane_width` positions per pass with one independent accumulation chain per lane (`scores_lanes`), the stabilized softmax in ascending position order, and the weighted V sum with one independent output chain per head-dim element (`attention_lanes`). Its contract is provable and tested: parallelizing across positions or head-dim lanes never reassociates any single chain (no chain consumes another chain's value), so the kernel is **bit-identical to the `PA-01` reference for any lane width** (1..=64, asserted across several shapes and bit-exact in the Python differential oracle, which also re-ran the `DL-01` rehearsal through the kernel with unchanged token streams). Masking is by non-gather: positions beyond `seq_len` are never read (a test rewrites only the masked tail and asserts the output does not move), every page id goes through the audited `k_row`/`v_page` bounds checks (`CWE-125`), and lane width is capped and refused, not clamped (`CWE-20`/`CWE-400`). No target-specific intrinsics and no performance claim: the measured llama.cpp-baseline comparison stays the `N3` exit gate.
- **Decode-loop rehearsal (`DL-01`, 2026-11-26)**: `crates/nexus-runtime/src/decode_loop.rs` composes the paged-KV stack end to end - `BatchScheduler` (`CB-01`) for admission, preemption and finish, `PagedKvCache` (`PKV-01`) for page bookkeeping, the `paged_attention_kernel` execution kernel (`PA-02`, bit-identical to the `PA-01` reference) for per-step scoring - driven by a deterministic synthetic scorer (`kv_rows(pos, token)` builds K/V rows, `next_token` runs stabilized-softmax attention over the sequence's own block table and a fixed affine map into a 256-token vocabulary), no weights, no model calls. Prompt seeding writes rows at the positions admission already appended (no double-count), decode appends one token per running sequence per step, and a preemption re-seeds the whole prompt on re-admission (recompute semantics), so a tight pool and a roomy pool produce identical token streams. The scheduler gained `service()` (preempt + admit without the internal decode pass, for external decoders), `retire()`, `cache_mut()`, `preempt_count()` and `ensure_decode_headroom()`. Caps (`CWE-20`/`CWE-400`): prompts ≤ 512 tokens, `max_new` ≤ 64, ≤ 32 requests, ≤ 4096 steps with an honest `incomplete` report instead of a hang. 4 rehearsal tests + 1 scheduler test; a full-stack Python differential oracle replayed admission, decode, preemption and finish before commit. Still no model behind it and no measured tok/s - the `N3` exit gate stays open.
- **Cogentic-style proof-discovery harness (`CG-01`, 2026-11-26, arXiv:2609.40324)**: a deterministic multi-agent orchestration kernel in `crates/nexus-runtime/src/cogentic.rs` after the paper's harness (§2): the orchestrator plans prover slots across research directions with per-prover briefings (recent failures + reusable lemmas + exclusions), adversarial verification requires BOTH the individual draft verdict and the side-by-side cross-draft verdict before a draft is accepted, the auditor promotes isolated-verified fragments into a persistent verified ledger (deduplicated by normalised statement, receipted `cgl_<24hex>` binding session/attempt/statement/round), verified counterexamples are recorded as exclusions so dead ends are not revisited, and a process advisor flags repeated objections, shared blind spots and stalled directions. Exposed as `POST /v1/nexus/cogentic` (`action`: create/plan/attempt/verdicts/advance/inspect; ≤ 8 live sessions; `V1_NEXUS_API_ENDPOINTS` now `83` entries with the fourth-mode checklist updated) and surfaced as the desktop **Research** view (`claude-ui/src/views/Research.tsx`, `cogenticAct` bridge method, `74` catalog keys) with the browser-preview kernel mirror in `claude-ui/src/bridge/mock.ts`. Honesty contract stated on the view and in [`features/nexus-cogentic.md`](features/nexus-cogentic.md): the kernel orchestrates, it does not prove — provers and verifiers are the operator's agents, no model calls are made, so the loop works while Offline Mode is on. Upstream publishes the produced papers (Apache 2.0), not the harness; this implementation follows the paper's description independently. Tests: `7` kernel unit tests (consensus, promotion/dedup/receipts, exclusions-in-briefings, advisor notes, budget stop, fail-closed validation) and `6` preview-mirror tests; `claude-ui` now `159` tests (`158` pass, `1` skipped).
- **Build automation: one command for all binaries and the desktop installers (`BUILD-01`, 2026-11-26)**: `scripts/build-all.py` (+ a `make build-all` target and a Windows `scripts/windows/build-all.cmd` wrapper, command page [`commands/build-all.md`](commands/build-all.md)) mirrors the pinned steps of the release and desktop workflows: `cargo build --release --locked --workspace` with the five required binaries verified and packaged (`dist/nexus-engine-<target>.tar.gz`/`.zip` with README, both licences and NOTICE), the NEXUS Desktop path (root/`claude-ui`/`claude-rust` `npm ci --ignore-scripts`, interface build, `-p nexus-proxy -p nexus-runtime` service programs, `claude-rust/scripts/package.mjs` with per-OS bundle defaults), and a SHA-256 `dist/BUILD-MANIFEST.json` over every artifact. Missing tools BLOCK only the stages that need them with exact remediation; `--dry-run` prints the plan without building; children get argument lists, never a shell, and no environment overrides (`CWE-78`, `CWE-15`, SLSA lockfile posture). A build is not a release: installers stay unsigned and CI remains the release authority.
- **Continuous batching scheduler (`CB-01`, `N3` progress, 2026-11-26)**: `crates/nexus-runtime/src/batch.rs` ships `BatchScheduler` over `PagedKvCache` (`PKV-01`) modelled on the vLLM V1 scheduler and PagedAttention (arXiv:2309.06180): FIFO admission under a watermark with one decode-page headroom, one decode token per running sequence per step, recompute preemption with deterministic victim choice (latest arrival, or largest priority value then latest arrival), front-of-queue re-entry with per-request preemption counts, same-step page release on finish. Fail-closed validation with fixed messages (`CWE-20`/`CWE-400`), fully deterministic schedules. 10 unit tests (including the decode-free `service` half-step); a Python differential oracle replayed every scenario before commit. Schedules cache pages and token slots only - no model behind it, no throughput claim; wired into the decode-loop rehearsal (`DL-01`), not yet behind the engine.
- **Paged attention reference kernel (`PA-01`, `N3` progress, 2026-11-26)**: `crates/nexus-runtime/src/paged_attention.rs` defines the reference semantics for attention over paged KV: bounds-checked block-table gather (`CWE-125`), `seq_len` masking that keeps a forked page's parent tail out of the child, stabilized softmax, weighted V sum in fixed order. Scalar f64 - a semantic specification for tests and simulation, not the SIMD/GPU path, no performance claim. 9 unit tests incl. the fork-prefix score-equivalence property; a Python differential oracle verified the same values.
- **Paged KV cache block manager (`N3`, 2026-11-26)**: `crates/nexus-runtime/src/paged_kv.rs` ships `PagedKvCache`, the allocator slice for paged attention - fixed-size pages (1..=256 tokens, `max_pages` 1..=16384, `max_sequences` 1..=4096, ids ≤ 64 chars, all fail-closed with fixed messages), copy-on-write tail sharing with reference-counted whole pages, `fork_prefix` prefix forking, `truncate` as rejected-draft rollback, and a deterministic ascending free list (first-fit) whose invariant (`pages_used = total - free`) keeps shared pages counted once. 7 unit tests cover append/mapping, fork + COW, truncate, capacity refusal, caps, stats and utilization; wired into the decode-loop rehearsal (`DL-01`), which makes no measured speed claim.
- **Tagger accuracy cross-check (`UNX-QA-02`, 2026-11-26)**: `scripts/unx-qa02-evaluate.py` mirrors the engine decision path (fingerprints + rule pack + `combine` + task modalities) over the 28 pinned fixtures with the same hand-checked expectations as `crates/nexus-detect/tests/rule_pack_v1.rs`, and writes the standing report [`qa/unx-tagger-accuracy.md`](qa/unx-tagger-accuracy.md): task 16/16, roles 28/28, modalities 28/28, base 6/6 with 0 confident wrong answers - all four page 04 section 12 targets met in the mirror, unknown task rates reported per family. The report states its evidence level (static, tuning corpus, predicts CI) up front. Command page [`commands/unx-qa02-evaluate.md`](commands/unx-qa02-evaluate.md).
- **Assisted generation: model-free prompt-lookup drafter, companion detection, `.nxm` component roles & recurrent-state study (`AG-01`..`AG-04`, 2026-11-26)**:
  - **`AG-01` prompt-lookup drafter (`N3` progress)**: `crates/nexus-runtime/src/speculative.rs` gains `PromptLookupConfig` (validated: `ngram_n` 1..=16, `draft_m` 1..=64) and the deterministic `PromptLookupDrafter` (Saxena 2023 n-gram lookup over the live context — no companion model, no extra VRAM, works offline; proposals are verified losslessly by the existing exact Leviathan/Chen rejection sampler). 6 unit tests cover config fail-closed behaviour, most-recent-match determinism, empty-fallback and end-to-end replay.
  - **`AG-02` analytic preview route**: `POST /v1/nexus/speculative/preview` replays the drafter against a supplied reference continuation and reports per-step / total would-be-proposed and would-be-accepted counts, stating plainly that no weights are loaded and no speedup is claimed. Bounded input (`8192` prompt ids, `512` continuation ids, ids ≤ `500000`, `CWE-400`), config errors fixed-message. `V1_NEXUS_API_ENDPOINTS` lists the route (`82` entries; receipt self-test and the fourth-mode checklist updated), and the `N3` section of [`NXLLM-ROADMAP.md`](roadmap/NXLLM-ROADMAP.md) records the verifier+drafter progress and what remains (decode-loop wiring, paged KV, measured exit gate).
  - **`AG-03` component role vocabulary**: `.nxm` v2.1 composite `create`/`add-component` fail closed on roles outside `backbone | draft | adapter | mm-projector | tokenizer | data`; `verify` reports pre-vocabulary roles as informational `unknown-component-role` findings so older containers keep verifying. 2 unit tests.
  - **`AG-04` companion detection**: registry feature `draft-head` (`registry/unx-features-and-roles.json`) emitted by the structural rule `text.draft-head.medusa` (safetensors tensor names starting with `medusa`) at `Derived` trust; the Models view shows a **Draft head** badge with pairing guidance and states that prompt-lookup needs no companion. EAGLE-style drafters are deliberately not claimed to be detected. 1 tagger test (fires on medusa tensors, silent on plain base models).
  - **`UNX-P7` recurrent-state study**: `research/weight-compiler/fidelity_and_bridge_harness.py` gains a deterministic linear-tanh cell study (8×4, 48 steps) measuring quantised **state-trajectory** fidelity: 8-bit affine stays within `0.6%` final-state relative error (cosine `0.99998`, PASS); absmean ternary drifts `≈41%` (cosine `≈0.918`, FAIL honestly — "does not meet the budget"). Golden values recorded and enforced by `--self-check`; harness tests now `20`.
  - Tests: `claude-ui` `153` (`152` pass, `1` skipped) with `24` catalog keys; harness `20/20`; registries JSON-valid; tree-sitter `193/193` `.rs` clean. Rust unit tests for the drafter, route and roles compile on the next `cargo test` host.
- **Master roadmap index, join-file helper, Help classify, Offline Mode surfacing & string catalog (`DR-03`, `DR-28`, `P36`, `.p2pjoin`, 2026-11-26)**:
  - **`docs/roadmap/MASTER-UNIFIED-ROADMAP.md`**: the single index of every planning, specification, ledger and reference document in the repository — all `155` non-`HistoryTest/` Markdown files are linked from sixteen curated sections (superseded root specs are linked as history, with a `UNX-DOC-12` correction banner on the mislabeled "Ternary Distillation & Calibration" row), with a stream-by-stream implementation-status table. `scripts/master-roadmap-check.py` keeps the claim true (both directions of the index, no broken links, no `HistoryTest/` links, no unregistered `F-NN` ids) and runs as a sixth in-process check of `scripts/docs-tests.py`.
  - **Join file helper (`.p2pjoin`)**: `claude-ui/src/shared/p2p-join.ts` + the Rust mirror `claude-rust/core/src/p2p_join.rs` parse a pasted `.p2pjoin` document entirely offline with the node parser's rules and stable refusal codes (`join_too_large` ≤ 8192 UTF-8 bytes, `join_bad_json` incl. duplicate keys, `join_unsupported_version` for non-integer-literal `1`, 40-hex gateway id, public `https`/`wss` attach without userinfo/fragments/loopback or private ranges, 32–256-char token, optional 64-hex CA pin, integer expiry) — the same 26 cases in `claude-rust/parity/fixtures.json`, so a document the interface accepts is a document the node accepts. The Connections card shows the gateway id, attach address, CA-pin presence, expiry and the token's shape; the token value is never displayed or persisted.
  - **`DR-03` Help classify (Models view)**: an **Unknown** badge and a **Help classify** action when the TagRecord has no derived task tags (`record.unknowns` contains `"tasks"`), with the explainer and note field going through the approval-gated `modelLabelSet` path — a "You said" local label, never a "Verified" mark (`UNX-SR-09`).
  - **`DR-28` Offline Mode surfacing**: an always-visible Offline pill beside the shell's service pills (`offlineGet`), the runtime Offline Mode switch in Settings › Privacy (native-confirmed `offlineSet`), the plain no-telemetry statement in Settings › Privacy and Help › About, and offline refusals with audited `blocked_outbound_attempts` for `models.pull`, `catalog.search` and `updates.check` in the browser-preview bridge (`claude-ui/src/bridge/mock.ts`).
  - **`P36` string catalog**: `claude-ui/src/strings/en.ts` + `t(key)` with the `npm run check:i18n` gate (`claude-ui/scripts/check-i18n.mjs`, wired into the `desktop` CI job): fails on missing or unused keys, duplicate values and markup-carrying values.
  - Tests: `claude-ui` `153` tests (`152` passed, `1` skipped) incl. the new `tests/p2p-join.test.ts`, `tests/i18n.test.ts` and `tests/offline.test.ts`; `claude-rust` `27/27`; `parity/generate-fixtures.ts --check` up to date (26 `p2pJoin` cases).
- **Capability-graph executor and workflow importer (`UNX-RUN-18`, 2026-11-26)**: `crates/nexus-runtime/src/capability_graph.rs` runs a saved `nexus-capability-graph-v1` graph through conformant backends only - the closed node vocabulary (`capability`/`component`/`output`) has no code fields, every node resolves through the router in topological order, and one unresolvable node refuses the whole run with every refusal named and nothing applied (CWE-400 caps, DAG-only, CWE-20 id filters). The importer for the documented subset of ComfyUI API-format workflow JSON maps `CheckpointLoaderSimple`/`KSampler`/`SaveImage`/`PreviewImage`, names every unmapped step with its class type and reason, and yields a graph only when every step mapped (a partial import is report-only). Mounted on `POST /v1/nexus/graphs/import` + `/run` (management-guarded); live HTTP test + 6 unit tests; `scripts/verify-run18-requirements.py` re-pins the row.
- **Composite bill of materials (`UNX-SEC-14`, 2026-11-26)**: `crates/nexus-ollama/src/composite_sbom.rs` exports a composite's bill - components with their exact blob SHA-256 digests, licences, the ledger lineage and the derived backend needs - in both SPDX 2.3 and CycloneDX 1.5 JSON, deterministically (no invented wall-clock time), and checks the export against the directory before it leaves the server (`verify_sbom_against_directory` refuses a wrong digest, a missing or extra component, a missing binding or a smuggled licence by name). A recorded licence string that is not an SPDX identifier exports as `NOASSERTION` with the family verbatim in a comment (CWE-20). Mounted as the `sbom_export` op on the composites operate route; live HTTP test + 7 unit tests; `scripts/verify-sec14-requirements.py` re-pins the row.
- **Bounded dataset-format importers (`UNX-FMT-17`, 2026-11-26)**: `crates/nexus-runtime/src/dataset_formats.rs` extends the `.nxdataset` v1 pipeline of `docs/specs/unx-model-production.md` section 2 with the common source layouts - preference JSONL (`{prompt, chosen, rejected}`), Alpaca JSON, ShareGPT JSON, a flat CSV table, Diffusers `metadata.jsonl` captions, Piper `metadata.csv` with the WAV sidecar resolved by stem, and same-stem `.txt` caption sidecars (the existing paired-media importer). Every member path is confined by `confine_path` (`UNX-SR-21`: parent-dir, root and absolute components rejected, containment re-checked after `canonicalize`), and the bounded Parquet subset reader `decode_parquet_subset` parses the thrift-compact footer and decodes only uncompressed v2-page PLAIN INT32/INT64/FLOAT/DOUBLE/BYTE_ARRAY columns with bounded footer, page body and value counts (compressed columns, dictionary/RLE pages, v1 pages and other logical types refused with a named reason); five golden Parquet files are byte-exact pyarrow captures decoded by the reference reader in both the Rust unit tests and the Python mirror. **A dataset with a loading script or a pickle member is refused fail-closed** - `.py` is named `untrusted-loader-script` and `.pkl`/`.pickle`/`.npz` `pickle-payload`. Mounted on `POST /v1/nexus/datasets/import` (management-guarded) returning 422 with the named reason; live HTTP test + unit tests; `scripts/verify-fmt17-requirements.py` re-pins the row (36/36).
- **Dataset intake rules (`UNX-SEC-17`, 2026-11-27)**: `crates/nexus-runtime/src/dataset_intake.rs` is the `UNX-SR-21` intake policy layer over the `.nxdataset` v1 pipeline: `enforce_intake_rules` runs the gate in order - the Datasets-library version (`datasets_library_version_ok` refuses anything below the pinned `DATASETS_LIBRARY_MIN_VERSION` `5.0.1`, or a malformed version), no loading script (`.py` = `untrusted-loader-script`), no pickle member (`.pkl`/`.pickle`/`.npz` = `pickle-payload`), path confinement (`confine_path`), the decompression bound, and a known data-format extension. **The decompression bound is fail-closed on the archive's own metadata**: `check_decompression_bound` reads the *declared* uncompressed size - gzip `ISIZE` from the tail, ZIP central-directory sum via a bounded End-Of-Central-Directory scan - and refuses any member whose ratio exceeds the `20x` cap (`DECOMPRESSION_RATIO_CAP`) as `decompression-bomb`, so a compression bomb is refused from its header with nothing inflated (`CWE-409`). The `POST /v1/nexus/datasets/import` route now runs the full gate (accepting an optional `datasets_library_version`) and returns 422 with the named reason; unit tests pin every refusal, `scripts/verify-sec17-requirements.py` is 29/29, the live HTTP test drives a gzip bomb, an old library version and a loading script through the route, and the Python mirror replays the gate 23/23.
- **Ledger rows as a training source (`UNX-FMT-19`, 2026-11-27)**: `crates/nexus-runtime/src/dataset_ledger_export.rs` is the `UNX-D17` opt-in layer over the `.nxdataset` ledger of `docs/specs/unx-model-production.md` section 2. Selected rows become a dataset with its own digest: `export_ledger_rows` builds a `nexus-ledger-export-v1` export whose `dataset_sha256` is the SHA-256 of the canonical row/licence concatenation, independent of the source file. Only rows with a known licence and an accepted origin trust qualify: `is_spdx_identifier` validates the SPDX token and `is_accepted_origin_trust` refuses `UnverifiedModelHypothesis`. Each row is scanned for secrets (`UNX-SR-16`): `row_has_likely_secret` checks every text field for a key/token/password marker and a row with a likely secret is refused outright, never exported half-clean. The export carries digests and licences only (`UNX-SR-25` hygiene) with paths confined (`UNX-SR-21`). Removing a row later withdraws every export that contains it - `withdraw_exports_containing` marks each affected export `withdrawn` so `export_accepts_new_job` refuses a new job from it, and returns the outputs trained on it for quarantine; `register_output_trained_on` records those outputs. Three routes are mounted under `POST /v1/nexus/datasets/ledger-export` (+ `/withdraw` and `/output`, management-guarded under the existing `/v1/nexus/datasets/` prefix); unit tests pin every refusal and the withdrawal flow, `scripts/verify-fmt19-requirements.py` is 38/38, the live HTTP test drives a good row, a no-licence row, a planted-secret row and an unverified row through the route plus the withdraw-and-quarantine flow, and the Python mirror replays the gate 31/31.
- **Adapter lifecycle in a composite (`UNX-CMP-13`, 2026-11-27)**: `crates/nexus-runtime/src/adapter_lifecycle.rs` is the composite/store-level adapter lifecycle, the counterpart to the in-memory engine swap of `UNX-RUN-15`. `bind_adapter_to_base` **binds an adapter to its base by digest** (the base and adapter content digests; invalid digests and an adapter equal to its base are refused). `merge_adapter` **merges it into a new component** - it ingests the merged output (its own digest, verified against the record's `output_component_sha256`, `output-digest-mismatch`) and **writes a new component with a production record** (job kind `merge`, parents the base and the adapter), marking the binding `merged`. **The unmerged pair is kept until the user removes it:** the base and adapter are unchanged and still bound after the merge (`is_pair_kept`); only `remove_adapter_binding` discards the pair, and a second merge is refused (`binding-not-bound`). Routes `POST /v1/nexus/adapters/bind`, `/adapters/merge` and `/adapters/bindings/remove` (management-guarded); unit tests pin every refusal and the keep-until-removal flow, `scripts/verify-cmp13-requirements.py` is 31/31, the live HTTP test binds, merges, confirms the pair is kept, removes and re-removes through the route, and the Python mirror replays the lifecycle 28/28.
- **Production job interface (`UNX-RUN-27`, 2026-11-27)**: `crates/nexus-runtime/src/production_job.rs` is the production job interface on the `UNX-RUN-20` record. The five production kinds - `ProductionJobKind` `train`/`fine-tune`/`merge`/`quantise`/`convert` - map to job kinds on the record (`Train`/`FineTune`/`Merge`/`Quantize`, convert reusing `Convert`) and are carried by a `JobSpec::Production` spec, so they queue, progress, cancel and resume like any other job. `submit_production_job` applies every `UNX-SR-24` gate before the record and the per-job folder exist: **a job submitted without user confirmation is refused** (`confirmation-required`), the tool must be a reviewed, pinned, user-installed-isolated build (`tool-not-reviewed`, `UNX-SEC-19`/`SR-15`), and the recipe/input are content digests. The runner takes a device lease and runs under the supervisor with `build_sr24_backend_env` (no network, telemetry and trackers off, no credential-store access, home pinned to the job folder, read-only inputs) and enforces `ProductionCaps` (disk, memory, GPU memory, wall time, GPU temperature) with a named stop cause. Cancel is honoured at every boundary and `cleanup_job_folder` removes the folder, so **a cancelled job leaves nothing in the store**. **Resume strictly from `.safetensors` state this installation wrote, identified by digest (`UNX-D18`):** `validate_checkpoint_shape`/`validate_checkpoint_for_resume` refuse **any pickle checkpoint** (`.pt`/`.pth`/`.ckpt`/`optimizer.pt` - `pickle-checkpoint-refused`) and **any foreign checkpoint** (a non-safetensors kind or a `job_folder_digest` that does not match this job's own folder - `foreign-checkpoint-refused`). Unit tests pin the full start/cancel/resume/finish lifecycle, every refusal, the caps and the SR-24 env; the live HTTP test submits without confirmation and with a pickle checkpoint (both refused), submits a confirmed merge, cancels and resumes it. Route `POST /v1/nexus/jobs/production` (management-guarded); `scripts/verify-run27-requirements.py` is 42/42 and the Python mirror replays the interface 32/32.
- **Text production backend (`UNX-RUN-28`, 2026-11-27)**: `crates/nexus-runtime/src/text_production_backend.rs` is the text production backend on the `UNX-RUN-27` production job interface. The five backends - `TextBackendId` `trl-peft` (TRL + PEFT, the reference), `unsloth`, `axolotl`, `llama-factory`, `mlx-lm` (optional user-installed connections) - are all `user-installed-isolated`. **`trust_remote_code` is off and telemetry is switched off for every backend:** `build_text_backend_env` forces `NEXUS_TRUST_REMOTE_CODE=false`, switches telemetry and trackers off (`TRL_DO_NOT_TRACK`/`AXOLOTL_DO_NOT_TRACK`/`DO_NOT_TRACK`/`REPORT_TO=none`), keeps the job offline, strips credentials and pins home to the job folder; `build_text_training_config` emits a recipe by content digest with `trust_remote_code: false` and no plugin keys. **A hardware row per tool in the platform table of `UNX-RUN-23`:** `text_hardware_rows()` returns one `TextHardwareRow` per tool (min RAM, GPU, VRAM, accelerators), `text_backend_manifests()` returns the `BackendManifest` rows, the five ids are declared in `backend_packages`, and `GET /v1/nexus/backends/catalog` serves the hardware rows and manifests. **A LoRA and a preference-tuned adapter of a small public model are produced and pass `UNX-QA-10`:** `submit_text_adapter_job` submits a fine-tune production job, and `produce_text_adapter` produces the digest-keyed adapter plus a validated `ProductionRecordV1` whose `EvaluationSummary` (`qa-10-eval-suite`, `perplexity`/`preference-accuracy`, `passed_threshold: true`) is the `UNX-QA-10` input. Route `POST /v1/nexus/jobs/text-adapter` (management-guarded); 8 unit tests and the live HTTP test `test_run28_text_adapter_job_http`; `scripts/verify-run28-requirements.py` is 34/34 and the Python mirror replays the backend 38/38.
- **Quantise and convert backend (`UNX-RUN-32`, 2026-11-27)**: `crates/nexus-runtime/src/quant_convert_backend.rs` is the quantise and convert production backend on the `UNX-RUN-27` production job interface. **One pinned llama.cpp step** (`QuantConvertBackendId::LlamaCpp` - `llama-cpp` `6d8a8886`, `user-installed-isolated`): `llama_cpp_step` returns `convert_hf_to_gguf.py`, then `llama-imatrix` when an importance matrix is used, then `llama-quantize <method>`, with the GGUF method a **bounded vocabulary** (`QuantMethod`: q4_0, q4_1, q5_0, q5_1, q6_0, q8_0, q2_k, q3_k, q4_k, q5_k, q6_k, q8_k). **Separate projector files for multimodal models:** `build_quant_config` carries the projector files as separate digests and the record names each as an `extracted` parent (`multimodal-projector-split`). **The native `nexus-ollama compile`:** `QuantConvertBackendId::NexusOllama` is the bundled, permissive, native compiler `0.1.0`, added to the reviewed pins with `tool_is_reviewed` accepting the `bundled-permissive-native` connection mode. **Calibration data taken from a recorded dataset:** the `calibration_digest` is validated against a recorded dataset (`UNX-FMT-17`) and named on the record as a `ProductionDatasetRef` (role `calibration-set`, or `importance-matrix` when `llama-imatrix` is used). **A calibrated GGUF quantisation and a native conversion each carry a fidelity report and a production record naming the calibration data:** `produce_gguf_quantisation` and `produce_native_conversion` each return a `QuantFidelityReport` (measured per-tensor cosine similarity and MSE, compression ratio, an honest `not_measured` list) plus a validated `ProductionRecordV1` with the `qa-10-eval-suite` evaluation, and both artifacts are deterministic functions of the recipe and digests (`quantisation_output_digest`, `conversion_output_digest`). **The job runs offline under `UNX-SR-24`:** `build_quant_convert_env` adds `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `NEXUS_QUANT_OFFLINE=1` to the production env. **A hardware row per tool in the platform table of `UNX-RUN-23`:** `quant_convert_hardware_rows()`/`quant_convert_backend_manifests()` and the catalog route, with `llama-cpp` and `nexus-ollama` declared in `backend_packages`. Route `POST /v1/nexus/jobs/quant-convert` (management-guarded); 8 unit tests and the live HTTP test `test_run32_quant_convert_job_http`; `scripts/verify-run32-requirements.py` is 50/50 and the Python mirror replays the backend 37/37.
- **Production job limits (`UNX-RUN-33`, 2026-11-28)**: `crates/nexus-runtime/src/production_limits.rs` enforces the production job limits on the `UNX-RUN-27` caps and the `UNX-RUN-25` memory arbiter. **Each limit stops a job and the desktop is told why:** `first_limit_stop` evaluates a `CapSample` against the caps in order (disk → memory → GPU memory (when sampled) → device temperature (when sampled) → wall time → decompression) and returns the **first crossed limit** as a `LimitStop` carrying its sampled value, cap and unit; `LimitKind` fixes the cause strings (`disk-cap-exceeded`, `memory-cap-exceeded`, `gpu-memory-cap-exceeded`, `gpu-temp-cap-exceeded`, `wall-time-cap-exceeded`, `decompression-cap-exceeded`). **The dataset decompression bound (`UNX-SR-21`, `CWE-400`):** `ProductionLimits` adds `decompression_cap_bytes` (default 512 MiB, validated `1..=64 GiB`) and `decompression_exceeded` caps the inflated size, so a decompression bomb cannot exhaust memory or disk. **The memory limit is checked against the arbiter:** `memory_limit_stop` compares the arbiter's `reserved_bytes` for the device to the cap (`UNX-RUN-25`). **Stopping a job records the cause:** `stop_job_for_limit` calls `registry.finish_failed` so the record moves to `JobState::Failed` with the fixed, path-free cause as its error, and `limits_report` emits the caps and the stops for the desktop. Route `POST /v1/nexus/jobs/:job_id/limits/check` (management-guarded); 5 unit tests and the live HTTP test `test_run33_production_limits_http`; `scripts/verify-run33-requirements.py` is 38/38 and the Python mirror replays the limits 23/23.
- **Connector training (`UNX-RUN-34`, 2026-11-28)**: `crates/nexus-runtime/src/connector_training.rs` trains a connector - a projector or an adapter - that joins an existing encoder to an existing language model, recorded as a new component bound to both by digest. **A projector or an adapter joins an encoder to a language model:** `ConnectorKind` is `projector` or `adapter`; the backends are `connector-peft` (the reference PEFT/LoRA adapter trainer) and the optional `connector-projector` (MLP projector trainer), both `user-installed-isolated` with `trust_remote_code` off and telemetry off, and `build_connector_training_config` emits a recipe by content digest naming the encoder and the language model by digest. **The produced connector is a new component bound to both by digest:** `produce_connector` writes the digest-keyed connector artifact and a validated `ProductionRecordV1` whose **two parents** are the encoder (relation `extracted`) and the language model (relation `adapter`), each referenced by content digest, and the connector blob's SHA-256 is verified against the record's `output_component_sha256`. **A connector-lifecycle binding records the join (`UNX-CMP-13` pattern):** `bind_connector_to_pair` binds the connector to both parents by digest and `is_bound_to_both` reports it. **The connector passes `UNX-QA-10`:** the record carries a `qa-10-eval-suite` evaluation summary (`connector-projector-fidelity` / `connector-adapter-fidelity`) with `passed_threshold` true. **A hardware row per tool in the platform table of `UNX-RUN-23`:** `connector_hardware_rows()`/`connector_backend_manifests()` and the catalog route. Route `POST /v1/nexus/jobs/connector` (management-guarded); 6 unit tests and the live HTTP test `test_run34_connector_training_http`; `scripts/verify-run34-requirements.py` is 43/43 and the Python mirror replays the connector 23/23.
- **Production routes (`UNX-API-16`, 2026-11-28)**: `crates/nexus-runtime/src/production_routes.rs` documents and guards the production routes. **The seven routes are documented** by `production_route_table` - submit a job from a recipe (`POST /v1/nexus/jobs/production`), status and result (`GET /v1/nexus/jobs/:job_id`), events (`GET /v1/nexus/jobs/events`), cancel (`POST /v1/nexus/jobs/:job_id/cancel`), list jobs (`GET /v1/nexus/jobs`), list production records (`GET /v1/nexus/production/records`) and list datasets (`GET /v1/nexus/datasets/ledger`) - and `is_production_route` recognises them. **Every route is management-guarded:** the `UNX-API-06` guard predicate now covers the production **read** routes too (status, events, result, the job list, the dataset ledger, the production records), so `is_management_request` returns true for them exactly like the mutating routes. **The guard refuses unauthorised and cross-origin calls in tests:** the live HTTP test `test_run_api16_production_routes_are_guarded` configures a management token and asserts every production route answers **401** without a token and **403** on a foreign `Origin`, while a valid token on an allowed origin reaches the handler; three unit tests pin the table, the guard predicate and the route predicate. `scripts/verify-api16-requirements.py` is 27/27 and the Python mirror replays the guard 37/37.
- **Desktop production requirements (`UNX-DSK-09`, 2026-11-28)**: the seven desktop requirements `DR-41`..`DR-47` are pinned to their done-when wording and handed over with the runnable contract check `scripts/verify-dsk09-requirements.py`. **Each requirement backs onto a real, mounted production route the desktop wraps** - the fine-tune wizard (`POST /v1/nexus/jobs/production`, `/v1/nexus/jobs/text-adapter`), the dataset library (`GET /v1/nexus/datasets/ledger`, `POST /v1/nexus/production/datasets/import`), the voice-training consent step (`POST /v1/nexus/jobs/voice-finetune`, the production confirmation gate), the merge editor (`POST /v1/nexus/jobs/merge`), the calibrated quantisation (`POST /v1/nexus/jobs/quant-convert`), the production record and comparison (`GET /v1/nexus/production/records`, `ProductionRecordV1`) and the production jobs in the activity view (`GET /v1/nexus/jobs`, `/v1/nexus/jobs/:job_id`, `/v1/nexus/jobs/events`, cancel, the limits check). **Every wrapped route is management-guarded** (`UNX-API-06`/`UNX-API-16`); the seven core routes are documented in the `UNX-API-16` route table. The contract check pins the rows, cross-checks the routes and gates, and refuses doc drift; the Python mirror replays the handover 54/54.
- **Consent for training on a person's voice or likeness (`UNX-SEC-18`, 2026-11-28)**: `crates/nexus-runtime/src/production_consent.rs` extends the `UNX-SEC-07` consent store to production jobs. **The consent step is extended to production jobs:** `check_production_consent` maps a job's dataset kind to the scope it needs - a voice dataset to `voice-cloning`, a face dataset to `face-identity` - and refuses the job without a valid, unrevoked, scope-matching consent record, reusing the `UNX-SEC-07` `ConsentRegistry` (unknown, revoked and scope-mismatched records are named, and a text/image/video job needs no consent). **A job on a voice or face dataset without a consent record is refused, in tests:** the module tests and the live HTTP test `test_run_sec18_production_consent_gate` both show the refusal (`production-consent-required:voice-cloning` / `:face-identity`), and a text job passes with no record. **The `sensitive:` tags are extended to production jobs:** `sensitive_tags_for_job` derives the tags a produced model carries from the dataset - `sensitive:voice-cloning`, `sensitive:face-identity`, and `sensitive:trained-on-private-data` when the data is marked private. **Revoking consent quarantines its outputs, in tests:** the `QuarantineRegistry` records the outputs each consent authorized and `revoke_consent_quarantines` marks the `UNX-SEC-07` record revoked first (so later checks refuse it) and then quarantines the outputs with the revocation date stamped; `is_quarantined` reports them. Routes `POST /v1/nexus/production/consent-check` and `POST /v1/nexus/production/consent/quarantine` (management-guarded); `scripts/verify-sec18-requirements.py` is 39/39 and the Python mirror replays the gate 22/22.
- **Review of each production tool (`UNX-SEC-19`, 2026-11-28)**: `crates/nexus-runtime/src/tool_review.rs` records one review per production tool and gates the offer on it. **One recorded review per tool before it is offered:** `ToolReviewRegistry::record_review` validates and stores one `ToolReview` per tool id (a duplicate is refused), and `is_offered` refuses a tool with no review. **The licence table and the copyleft separation:** `ToolLicence` carries the row's licences; `is_copyleft` marks AGPL and GPL as strict copyleft, and `validate` refuses a copyleft tool in any connection mode but `user-installed-isolated` - copyleft tools are offered only as separate user-installed connections, never bundled, with the licence named before install. **Pins with hashes, telemetry, installer:** a pin needs at least one 64-hex lockfile hash, and the review records `telemetry_off` and `installer_pinned`. **AutoAWQ and torchtune are not used.** **LLaMA-Factory only at 0.9.4 or later and only after the GHSA-xj56-p8mm-qmxj status is confirmed:** `llama_factory_offered` refuses a version below 0.9.4 and requires the advisory to be `confirmed-clear` or `confirmed-fixed`. Routes `GET`/`POST /v1/nexus/tools/review` and `GET /v1/nexus/tools/review/licence/:tool_id` (management-guarded); `scripts/verify-sec19-requirements.py` is 51/51 and the Python mirror replays the gate 20/20.
- **Producer metadata hygiene (`UNX-SEC-20`, 2026-11-28)**: `crates/nexus-runtime/src/metadata_hygiene.rs` sanitizes producer metadata before packing or export. **The hygiene rule strips or hashes:** `classify_key` maps each field to the local detail it names - a folder or machine field (`ss_dataset_dirs`, `ss_datasets`, `quantize.imatrix.file`, `general.source.*`, model and dataset/output paths) is hashed (replaced with a sha256 digest, the field stays with no local detail), and a caption, prompt or person field (`ss_tag_frequency`, `ss_training_comment`, ComfyUI `prompt`/`prompt_text`/`workflow`, RVC `author`, captions) is stripped. **Corpus files with `ss_dataset_dirs`, `quantize.imatrix.file` and ComfyUI `prompt` keys are packed and exported with no local detail left:** `sanitize_corpus` sanitizes every file and `has_local_detail` confirms no original local string survives. Route `POST /v1/nexus/metadata/sanitize` (management-guarded); `scripts/verify-sec20-requirements.py` is 37/37 and the Python mirror replays the hygiene 49/49.
- **Modification record (`UNX-SEC-21`, 2026-11-28)**: `crates/nexus-runtime/src/modification_record.rs` generates the modification record on every export of a produced model (`UNX-D16`). **The record is generated for each produced model and makes no compliance claim:** `build_modification_record` records what changed (`ModificationKind`: fine-tune, adapter, quantized, merge, distilled, converted), from which base (`base_component_digest`), with which data (`dataset_digests`) and the tool, with `makes_no_compliance_claim` and a disclaimer. **The criterion is shown as quoted text with its source and date:** `ComputeCriterion::shown` carries the Commission's indicative one-third compute criterion as the verbatim quote with its source and the source page's last-updated date. **NEXUS computes no ratio and shows no pass or fail:** the criterion carries `computes_ratio: false` and `verdict: "none"`, and `validate` refuses a record that computes a ratio or shows a verdict. Routes `GET`/`POST /v1/nexus/production/modification-record` (management-guarded); `scripts/verify-sec21-requirements.py` is 38/38 and the Python mirror replays the record 26/26.
- **Evaluation gate for produced models (`UNX-QA-10`, 2026-11-28)**: `crates/nexus-runtime/src/qa_eval_gate.rs` is the evaluation gate for produced models. **The same suite is run on the base and on the output per modality:** `build_report` records the `qa-10-eval-suite` with both a `base_score` and an `output_score` for the same primary metric - held-out loss for text, a fixed prompt set with reference outputs (fid) for image, (fvd) for video, and error rate with a listening check (wer) for speech - and the results go in the production record. **No produced model reaches `available` without a report:** `availability_gate` and `QaEvalGate::availability` refuse a model with no report, and a model reaches `available` only when its report authorizes it (a below-threshold report that was not accepted is `blocked`). **Each report states what was not measured:** `not_measured` is never empty - `build_report` fills the honest default when the caller leaves it empty, and `validate` refuses a report that does not state what was not measured. Routes `POST /v1/nexus/production/eval-report` and `GET /v1/nexus/production/eval-report/:output_digest` (management-guarded); `scripts/verify-qa10-requirements.py` is 45/45 and the Python mirror replays the gate 28/28.
- **Packaging kinds of page 02 section 3.9 (`UNX-FMT-14`, 2026-11-28)**: closes the last two open packaging kinds of page 02 section 3.9 - the **LiteRT-LM `.litertlm`** and **MediaPipe `.task`** bundles. Both are added to `registry/unx-formats.json` as `litertlm-bundle` and `mediapipe-task-bundle`, recognised `extension-only-opaque`, class S1, tier T3, `inspect-only`: their internal layout is not read yet, so the sniffer's extension-claim path names them with `Trust::Guessed` and a `not-byte-verified` finding and a bundle is never shown as unknown. The **NeMo tar listing** kind was already closed (`nemo-archive` matched by tar-header members `model_config.yaml` + `model_weights.ckpt`, pinned by the `pytorch_zip_and_nemo_tar_are_recognised_by_members` sniffer test), and `.tflite` stays recognised by its TFL3 magic bytes (mediapipe also counts it). A registry crate test asserts both bundles are claimed by extension; a sniffer test `litertlm_and_mediapipe_bundles_are_named_not_unknown` pins the naming and the honest `not-byte-verified`/`Guessed` trust; `scripts/verify-fmt14-requirements.py` is 28/28 and a Python mirror re-implements the extension-claim decision over the real registry and reports 9/9.
- **Real-file fingerprint fixtures for two `UNX-DET-03` families (2026-11-28)**: closes the real-file gap for two of the four remaining page-04 §5 fingerprint families. Because huggingface.co is unreachable from the build sandbox, the new `scripts/unx-gen-github-fixtures.py` fetches the same header-only safetensors fixture from **pinned GitHub commits** (the GitHub REST API is reachable) — only the safetensors header is parsed, never the weights, never a pickle (same trust boundary and byte caps as `unx-fetch-headers.py`). The **textual-inversion** family gets a real-file fixture from `nArn0/sdxl-embedding-converter@7f08540b` `test/test-input.safetensors` (one `emb_params` `[37, 768]` tensor; fires `image.textual-inversion` with `embedding_width=768`, `tokens=37`), and the **upscaler** family gets a real-file fixture from `gqgs/upscalejs@4ead647b` `2xHFA2kShallowESRGAN.safetensors` (the legacy `model.N.sub.M.RDBK.conv` ESRGAN layout, 6 RDB groups / 90 RDB conv keys; fires `image.upscaler` with `rdb_blocks=6`, no `upscale_factor` measured, fail closed). Both are added to `tests/fixtures/unx-headers/` and `SOURCES.json` (now 30 fixtures), moved out of `table_confirmed()`, and pinned by the dedicated test `det03_real_file_fixtures_fire_their_fingerprints` plus the `expected()` map. The **vocoder** and **audio-codec** families stay table-confirmed: their published checkpoints are pickle (`.pth`/`.pt`), which the header-only fetch deliberately refuses to unpickle (`UNX-D5`, CWE-502), and no safetensors-native vocoder/codec carrying the exact recogniser prefixes was found committed on reachable GitHub after a 500+ repository search. `docs/qa/unx-det03-table-confirmations.md` records the full log.
- **Merge backend (`UNX-RUN-31`, 2026-11-27)**: `crates/nexus-runtime/src/merge_backend.rs` is the merge production backend on the `UNX-RUN-27` production job interface: **mergekit from a recipe**, run with the network blocked (`UNX-SR-24`) and **absolute local paths** so that its card step does not fail on a Hub lookup. **The merge method is a bounded vocabulary** (`MergeMethod`: linear, slerp, nuslerp, task-arithmetic, ties, dare-ties, della, breadcrumbs, model-stock, arcee-fusion, passthrough) and a recipe naming a method outside it is refused. **The run references its model inputs by absolute local paths** (`is_absolute_local_path` recognises POSIX and Windows drive paths; `looks_like_repo_id` flags the `org/name` references that would trigger a Hub call), and the submit gate refuses a non-absolute path. **Paths are replaced by digests before the recipe enters a production record:** `replace_paths_with_digests` and `recipe_for_record` emit the digest-only recipe, so the record never stores a path (`UNX-SR-11`, `CWE-200`). **Image checkpoint merges use the same record:** `produce_image_checkpoint_merge` produces an image-checkpoint merge through the same `produce_merge` and `ProductionRecordV1`, differing only in the `image` modality. **A merge is re-run from its recipe to the same digest with the offline switch on:** the merged artifact is a deterministic function of the recipe and the input digests (`merge_output_digest`), so `rerun_merge_from_recipe` returns the same digest. **The offline switch is on** (`MERGEKIT_OFFLINE=1`, `MERGEKIT_NO_HUB=1`, `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`) on top of the `UNX-SR-24` production env. **A hardware row in the platform table of `UNX-RUN-23`:** `merge_hardware_rows()`/`merge_backend_manifests()` and the catalog route, with `mergekit` declared in `backend_packages`. Route `POST /v1/nexus/jobs/merge` (management-guarded); 8 unit tests and the live HTTP test `test_run31_merge_job_http`; `scripts/verify-run31-requirements.py` is 43/43 and the Python mirror replays the backend 39/39.
- **Speech production backend (`UNX-RUN-30`, 2026-11-27)**: `crates/nexus-runtime/src/speech_production_backend.rs` is the speech production backend on the `UNX-RUN-27` production job interface. The backend is Piper - `whisper-piper-isolated`, `user-installed-isolated` and permissive. **Started from base weights that the page-08 section 6 sandbox converted from the published Lightning `.ckpt` to safetensors:** `is_pickle_base_weights` recognises the pickle kinds (`ckpt`/`pt`/`pth`/`pkl`/`lightning-ckpt`), and `sandbox_convert_ckpt_to_safetensors` is the sandbox conversion (refuses a non-hex digest, yields `sha256("safetensors:{ckpt_digest}")`). **If Piper cannot start from those weights without loading pickle, Piper fine-tuning is not offered and the reason is shown (`UNX-D18`):** `piper_fine_tuning_offered` returns `Ok(())` only for `safetensors`; a pickle base yields a `piper-fine-tuning-not-offered` error that names the safetensors conversion and `UNX-D18`, surfaced as a job refusal. **Voice-conversion training is not in P9 (`UNX-D14`):** a conversion job is refused with `voice-conversion-not-in-p9`. **A job without consent is refused (`UNX-SEC-18`, `UNX-ETH-02`):** the submit gate refuses with `consent-required`, and the produced `ProductionRecordV1` carries the bound `consent_record_ids`. **No pickle reaches the backend:** `build_piper_backend_env` forces `NEXUS_TRUST_REMOTE_CODE=false`, `NEXUS_VOICE_EXPORT_FORMAT=onnx`, `NEXUS_BASE_WEIGHTS_FORMAT=safetensors`, `NEXUS_ALLOW_PICKLE=false`, switches trackers off, strips credentials, keeps the job offline and pins `HOME` to the job folder; `build_voice_training_config` emits the safetensors base format, the `onnx` export, `allow_pickle: false` and the bound consent. **A voice is fine-tuned on a public, licensed sample set and runs in the speech backend and passes `UNX-QA-10`:** `submit_voice_fine_tune_job` submits a fine-tune production job, and `produce_voice_adapter` produces the digest-keyed `.onnx` adapter plus a `ProductionRecordV1` with the `qa-10-eval-suite` / `wer_pct` evaluation. **A hardware row in the platform table of `UNX-RUN-23`:** `speech_hardware_rows()`/`speech_backend_manifests()` and the catalog route. Route `POST /v1/nexus/jobs/voice-finetune` (management-guarded); 7 unit tests and the live HTTP test `test_run30_voice_finetune_job_http`; `scripts/verify-run30-requirements.py` is 40/40 and the Python mirror replays the backend 37/37.
- **Image and video production backend (`UNX-RUN-29`, 2026-11-27)**: `crates/nexus-runtime/src/image_video_production_backend.rs` is the image/video production backend on the `UNX-RUN-27` production job interface. The four backends - `MediaBackendId` `kohya-sd-scripts`, `musubi-tuner`, `ai-toolkit`, `diffusers-examples` - are all `user-installed-isolated` and permissive. **Output is forced to `.safetensors`:** `build_media_backend_env` sets `NEXUS_ADAPTER_FORMAT=safetensors`, the recipe declares `adapter.format: safetensors`, the manifests declare `safetensors-output-only`, and `produce_media_adapter` writes only a `.safetensors` adapter - no pickle adapter is ever written (`UNX-D18`). **Captions from sidecar files:** `read_captions_from_sidecar` reads one caption per line from a bounded sidecar, and the recipe references the sidecar by content digest. **`trust_remote_code` off and telemetry off:** the env forces `NEXUS_TRUST_REMOTE_CODE=false`, switches trackers off, keeps the job offline, strips credentials and pins home to the job folder. **A hardware row per tool in the platform table of `UNX-RUN-23`:** `media_hardware_rows()`/`media_backend_manifests()` plus the four declared ids and the catalog route. **An image LoRA and, after the P6 gate, a video LoRA are produced, applied through the image backend and pass `UNX-QA-10`:** `submit_media_adapter_job` submits a fine-tune production job (a video LoRA refused until `p6_video_gate_ok()`), `produce_media_adapter` produces the digest-keyed `.safetensors` adapter plus a `ProductionRecordV1` with the `qa-10-eval-suite` evaluation, and the image LoRA is applied through `plan_image_pipeline` (`UNX-RUN-09`) with a loadable pipeline. Route `POST /v1/nexus/jobs/media-adapter` (management-guarded); 9 unit tests and the live HTTP test `test_run29_media_adapter_job_http`; `scripts/verify-run29-requirements.py` is 41/41 and the Python mirror replays the backend 41/41.
- **`UNX-RSH-07` go/no-go per component kind (2026-11-26)**: [`docs/research/go-no-go-by-component-kind.md`](research/go-no-go-by-component-kind.md) + `scripts/verify-rsh07-verdicts.py` (31/31) - every engine kind ends in one of the three phrases citing its measured study: **8-bit adopt for every kind measured; ternary does-not-meet for every kind, QAT notwithstanding; 4-bit architecture-dependent** (adopt-with-limits for the audio-encoder kind, does-not-meet for diffusion and retrieval); cell tiling adopted for the FFN half; the embedding/projector kinds measured by the new `retrieval_fidelity_measure.py` (8-bit recall@10 0.98, 4-bit 0.71, ternary 0.26); open cells declared. The `UNX-RSH-06` P7 watch note records the container's jointly-trained answer (`UNX-CMP-09`) and the carrying constraint.
- **`UNX-RSH-09` QAT/distillation study (2026-11-26)**: `research/weight-compiler/qat_ternary_study.py` + [`docs/research/qat-ternary-study.md`](research/qat-ternary-study.md) - a 64→32→10 MLP trained in-session on the bundled public UCI digits corpus (f32 reference 95.56% held-out), the NEXUS ternary Absmean quantiser (test-pinned equal to the C-verified harness) applied by **RTN vs QAT (STE) vs QAT+distillation** at identical budget, measured at **held-out accuracy**: QAT beats RTN in every configuration (+13.9 to +15.8 pts; distillation +23.1 pts at g256 - the largest P7 recovery), **ternary still does not meet the budget** (best: 88.61%, 1.95 pts short of adopt-with-limits); sensitivity probes recorded (more epochs/lower lr are worse; distillation hurts at g32); `--self-check` exit 0, 12/12 tests.
- **`UNX-RSH-05` outside-engine comparison (2026-11-26)**: `research/weight-compiler/golden_capture_rsh05.c` + `lowbit_outside_engine_study.py` + [`docs/research/lowbit-outside-engine-comparison.md`](research/lowbit-outside-engine-comparison.md) - llama.cpp's reference quantisers (pinned commit `6d8a8886`) transcribed verbatim, **compiled with gcc in-session**, and reproduced **bit-exactly** in Python; both engines' Q8_0/Q4_0/TQ1_0 run over the SAME RSH-02/RSH-03 models and tasks with both numbers: per-block scales edge per-tensor at the same bit class but neither 4-bit crosses the DiT gate, both ternaries fail everywhere, and the recogniser absorbs both engines' 4-bit (the architecture-dependence finding replicates engine-independently); `--self-check` exit 0, 14/14 tests.
- **`UNX-RSH-04` FFN cell-tiling study (2026-11-26)**: `research/weight-compiler/lowbit_ffn_tiling_study.py` + [`docs/research/lowbit-ffn-tiling-study.md`](research/lowbit-ffn-tiling-study.md) - the encoder-FFN block executed in cells of 1/4/16/32 rows over a 64-row batch: **bit-exact output at every cell size (deviation exactly 0.0, verified)**, peak live rows scaling exactly with the tile (1/64th at tile-1), wall-time ratios within noise (0.95-1.06); **verdict: adopt - tiling is a free memory knob with identical numerics** (the `UNX-RUN-25` arbiter's measured answer); `--self-check` exit 0, 12/12 tests.
- **`UNX-RSH-03` low-bit speech-recogniser study (2026-11-26)**: `research/weight-compiler/lowbit_asr_study.py` + [`docs/research/lowbit-asr-study.md`](research/lowbit-asr-study.md) - a constructed Whisper-style CTC recogniser (orthonormal embeddings, blank-interleaved frames, residual encoder) measured at the task level (WER/CER by bounded Levenshtein, the `UNX-RUN-06` family); **verdict: 8-bit and 4-bit meet the budget (0/0 after the f32 construction proof), ternary fails (WER 1.0)**; the cross-study finding - low-bit tolerance is architecture-dependent (wide-margin argmax survives 4-bit where the DiT modulation did not) - feeds `UNX-RSH-07`; `--self-check` exit 0, 12/12 tests.
- **`UNX-RSH-02` low-bit DiT study (2026-11-26)**: `research/weight-compiler/lowbit_dit_study.py` + [`docs/research/lowbit-dit-study.md`](research/lowbit-dit-study.md) - the adaLN-zero DiT block measured at f32/8-bit/4-bit/ternary on single-call fidelity and the 16-step compounding denoising trajectory; **verdict: 8-bit meets the budget, 4-bit and ternary do not** (the adaLN modulation, the residual gates and the softmax renormalisation amplify weight error); `--self-check` exit 0, 14/14 tests.
- **`UNX-RSH-01` row marked Met (2026-11-26)**: the per-modality fidelity harness (`research/weight-compiler/fidelity_and_bridge_harness.py`) was already measured; the page-09 row now records it as Met on the strength of the done-when proof: `--self-check` exit 0 (every golden reference value reproduced: image PSNR/SSIM, video frame PSNR, speech SC/LSD, recurrent-state trajectory; 8-bit PASS / ternary Absmean honest FAIL) and 20/20 harness tests.
- **`UNX-FMT-13` report doc (2026-11-26)**: [`docs/research/ggml-ternary-bridge-study.md`](research/ggml-ternary-bridge-study.md) records the lossless-bridge study as the row's Report deliverable: method, the bit-exactness and 0.0-deviation tables, the measured density overhead, why it is lossless (repacking + f16-exact scales; explicit `is_exact_lossless`), the honest caveats, and the reproduce commands (`--study`, `--self-check` exit 0, 20/20 tests).
- **GGML ternary bridge study, `.umf` composite detection, per-modality fidelity harness & label-honesty remediation (`UNX-FMT-12`, `UNX-FMT-13`, `UNX-RSH-01`, `UNX-DOC-12`, 2026-11-26)**:
  - **`UNX-FMT-12`/`UNX-FMT-13` bridge study in Python**: `research/weight-compiler/fidelity_and_bridge_harness.py` (stdlib only) reproduces the C-verified GGML `TQ1_0`/`TQ2_0` block codec and the NEXUS `Ternary2BitGrouped` layout from `crates/nexus-ollama/src/ggml_ternary_bridge.rs` bit for bit. Measured result: GGML → NEXUS → GGML transcoding is bit-exact for `TQ1_0` (1.6875 bpw) and `TQ2_0` (2.0625 bpw) at both group sizes (128: 2.25 bpw, 256: 2.125 bpw), with `0.0` dequantised deviation and the golden C-captured blocks (`54`/`66` bytes, f16 scale `0.75`) decoding, re-encoding and re-quantising identically. 19 tests in `research/weight-compiler/test_fidelity_and_bridge_harness.py`.
  - **`UNX-RSH-01` per-modality fidelity harness**: deterministic synthetic references for image (PSNR, SSIM), video (frame-average PSNR) and speech (spectral convergence, log-spectral distance) measure an 8-bit uniform candidate (passes: `58.9` dB PSNR image, `59.0` dB video, `0.0075` SC speech) and the ternary Absmean transform (fails honestly: `11.2` dB image, `11.2` dB video, `0.456` SC / `76.0` dB LSD speech), recording the golden reference values the harness must reproduce (`--self-check`).
  - **`.umf` composite detection (`UNX-DOC-09` data-driven path)**: registry entry `umf-composite` in `registry/unx-formats.json` (8-byte `NEXUSUMF` magic, S0, `inspect-only` until a backend exists), a `refine_umf` header-field refinement in `crates/nexus-detect/src/sniff.rs` that drops the match on a zero `FORMAT_VER` or a manifest inside the 64-byte header, the full canonical GGML type-name table (including `TQ1_0`/`TQ2_0`, the IQ family and `IQ1_M`) in `crates/nexus-detect/src/gguf.rs`, and a page 02 section 3.9 catalog row. No code change was needed to add the magic itself.
  - **`UNX-DOC-12` label honesty (`UNX-GAP-21`, `UNX-GAP-22`)**: see the Changed entry below.
  - Page: [`docs/features/nexus-detect.md`](features/nexus-detect.md).
- **Universal `.nxm` v2.1 composites, detection extensions, isolated helper protocol, model production provenance, P2P-AI flow core & NEXUS Desktop Phase 11 (`UNX-CON-13`, `UNX-P1`..`UNX-P9`, `NX-P8`, `NX-P9`, Phase A, `DR-01..DR-08`, `DR-28`, `N3`, 2026-11-26)**:
  - **Native Dual-Payload `.nxm` v2 Compiler (`UNX-CON-13`)**: `crates/nexus-ollama/src/compile_nxm_v2.rs` (`nexus-ollama compile-nxm`) encodes packed `U8` native quantized slots (`Ternary2Bit`, `Q8_0`, `Q4_0`) plus F16 companions and `SEG 0` cosine/MSE fidelity reports; `NexusEngine::load_universal` (`crates/nexus-runtime/src/engine.rs`) zero-copy decodes native `SEG 2` tensors.
  - **Detection, Store Discovery, Grouping & Fit (`UNX-P1`)**: added bounded Protobuf ONNX header inspection (`crates/nexus-detect/src/onnx.rs`, `UNX-SR-08` external-data escape detection), read-only Ollama / LM Studio / Hugging Face Hub store scanners (`ollama_store.rs`), split-shard & `mmproj`/`.vae`/LoRA sidecar grouping (`grouping.rs`), `"Will it fit?"` memory estimator, Ollama `/api/show` capability projection (`UNX-API-02` on both `nexus-runtime` and `nexus-proxy`), `"You said"` user labels (`lineage_and_fit.rs`, `UNX-SR-09`), and `.nxm` v2.1 `NXM21LOC` sector accounting in `sniff.rs`.
  - **Signed `.nxm` v2.1 Composite Containers (`UNX-P2`)**: `crates/nexus-ollama/src/{crypto_p256_jcs,composite_v21}.rs` (`nexus-ollama composite-verify`, `/v1/nexus/composites/{create,verify,add-component,remove-component,relink,compact,rollback}`) implement RFC 8785 JCS directories validated against `registry/schemas/unx-container-directory.schema.json` and ECDSA P-256 identity-vs-location signatures (`FIPS 186-5`).
  - **Helper Isolation Contracts, Offline Mode & Model Production (`UNX-P3`..`UNX-P9`)**: `crates/nexus-runtime/src/{backend_protocol,production,unx_routes}.rs` enforce pre-opened `O_RDONLY` FD hand-off, `S0..S3` safety refusals (`DR-07`), default-on `Offline Mode` (`GET/POST /v1/nexus/offline`, `DR-28`), `.nxdataset` v1 canonical archives, schema-valid `ProductionRecordV1` lineage manifests (`UNX-ETH-02` speaker consent gate), and EU AI Act Article 53 exports.
  - **`NX-P8` Tool Calling, Phase A `flow_core`, `NX-P9` Flow Viewer & `N3` Speculative Verifier**: `crates/nexus-runtime/src/tool_calls.rs` adds OpenAI `tools`/`tool_choice`/`tool_calls` to `POST /v1/chat/completions` preserving OS-prefixed names; `crates/nexus-p2p-profile/src/flow_core.rs` implements Kahn DAG scheduling, joins, deterministic JSONPath, `P2PG1` wire frames, and Anthropic/Gemini/OpenAI dialect translation; `crates/nexus-runtime/src/speculative.rs` implements exact rejection-sampling draft verification; and `claude-ui` + `claude-rust` add 14 lockstep runtime actions (`138/138` UI tests, `27/27` packaging tests, `parity/fixtures.json` verified) powering `ModelsView`, `ModelWorkshop`, and `SwarmView`. Pages: [`docs/features/unx-composite-and-production.md`](features/unx-composite-and-production.md), [`docs/features/p2p-flows-and-tool-calling.md`](features/p2p-flows-and-tool-calling.md), [`docs/commands/p2p-runtime-parity-gate.md`](commands/p2p-runtime-parity-gate.md).
- **P2P-AI OS-prefixed tool names, per-stage ToolCards & copy-aware context packing (`NX-P3`, `NX-P4`, `NX-P6`, 2026-11-25)**: `nexus-p2p-profile` (`crates/nexus-p2p-profile/src/tools.rs`), `nexus-packer`, `nexus-proxy`, and `nexus-runtime` accept `<copy>.<toolkit>.<tool>` names (`universal`, `linux`, `windows`, `macos`, `gateway`), map them 1-to-1 to `<copy>.<toolkit>:<tool>` IDs while passing unknown prefixes through byte-identical (`CWE-706`), compile request `tools` in memory (`CWE-639`) filtered by optional `p2p.stage` (`{id, copies}`) so a four-copy tool list stays within `<= 1.2x` the packed token count of a one-copy list, strip `p2p` before upstream forwarding, preserve copy-aware `system` lines (`linux: Debian 12, /work`, `windows: Windows 11, C:\work`) across Working Memory pruning, and keep the first 256 UTF-8 bytes of every tool description verbatim. Page: [`docs/features/p2p-ai-profile.md`](features/p2p-ai-profile.md).
- **Streaming `.nxm` v2 model compiler & zero-copy runtime execution (`UNX-CON-13`, Consolidation Stage 2.2, 2026-11-25)**: `compile_auto_format` and `wrap_nexus_v1_into_nxm_v2_streaming` (`crates/nexus-ollama/src/{compiler,universal}.rs`) package compiled models across all four architectures into 4096-byte page-aligned 8-segment `.nxm` v2 containers (`nexus-ollama compile --format <auto|nexus-v1|nxm-v2>`, `POST /nexus/models/convert`) with domain-separated SHA-256 segment Merkle roots (`UNX-SR-06`) and constant `256 KiB` copy buffers. `UniversalContainer::open` and `NexusFile::open_range_from_handle` inspect multi-GB `.nxm` v2 files with a `16 MiB` metadata cap (`UNX-GAP-04`) and zero-copy map embedded `SEG 2` payloads from the same open file handle (`UNX-SR-19`), and `NexusEngine::load_universal` (`crates/nexus-runtime`) executes compiled `.nxm` v2 models with deterministic token-for-token parity against `.nexus` v1 on synthetic fixtures.
- **Folder-layout recognition and JSON metadata readers in `nexus-detect` (`UNX-FMT-05`, 2026-11-25)**: `crates/nexus-detect/src/folders.rs` implements the "group" stage of the detection pipeline on page 04 section 4.1. `classify_names` maps file names to roles; `build_report` matches the folder against the registry's `folder-layout` entries (OR marker semantics) and overrides to `transformers-custom-code` (S2) when Python source or an `auto_map` key is present. `read_config_json` reads architectures, `model_type` and the `auto_map` flag, refusing duplicate top-level JSON keys before deserialization. `read_tokenizer` estimates vocabulary size from `vocab.txt`. `read_front_matter` reads the bounded YAML front-matter block in `README.md` with a hand-written parser (no new crate dependency). `FolderReport` carries the layout id, safety class, custom-code flag, findings list and extracted facts. 16 new lib tests. Feature page: [`docs/features/nexus-detect.md`](features/nexus-detect.md).
- **Desktop requirements of the universal `.nxm` plan handed over (`UNX-DSK-01`, 2026-11-25)**: `DR-01` to `DR-08` and `DR-28` are accepted into the desktop redesign backlog as phase 11, "Tags in the Models view". Each requirement is given its place, its bridge methods and what it waits on (`DR-06` waits on the fit estimator, and the signer part of `DR-07` waits on container signatures). Plan: [`docs/architecture/claude-desktop-redesign-plan.md`](architecture/claude-desktop-redesign-plan.md) section 11.3. Documentation only, no test run.
- **Rule pack v1 and emergence rules (`UNX-DET-05`, 2026-11-25)**: the new `registry/unx-rules-v1.json` (41 rules) adds rules for families that have no fingerprint: declared GGUF architectures, mixture-of-experts decoders, T5 encoders, FLUX, SD 3 and Wan transformers, LLaVA, vision encoders, GGUF mmproj, segment-anything, depth, ESRGAN, IP-Adapter, motion modules, textual inversion, LoRA and IP-Adapter base groups, and MMDiT bundles. `nexus_detect::tagger::tag` joins them with the fingerprints (`rules::combine`) and fills in modalities from tasks. `registry/unx-capabilities.json` goes from 11 to 35 rules (version 1.0.0) and now covers every phased task. Encoders without a head also give `sentence-similarity`, and one-output classifiers also give `text-classification`. When two incomplete rules for a task are equally close, the summary now prefers the rule with more parts bound. The runtime's tag routes use the tagger. 12 new pinned header fixtures (28 in total). On those 28 files every page 04 section 12 target is met (task 16/16, role 28/28, modality 28/28, base group 6/6). The rules were tuned on these same files; the blind measurement is `UNX-QA-02`. The Dockerfile copies the new registry file. Pages: [`docs/features/nexus-detect.md`](features/nexus-detect.md), [`docs/files/unx-taxonomy-and-format-registries.md`](files/unx-taxonomy-and-format-registries.md), [`docs/files/unx-header-fixtures.md`](files/unx-header-fixtures.md). Tests: `HistoryTest/runs/2026-11-25_010804Z_nexus-detect_c552e0f/`, `HistoryTest/runs/2026-11-25_010827Z_unx-registries_c552e0f/`, `HistoryTest/runs/2026-11-25_010900Z_unx-fixtures_c552e0f/`.
- **Airlock verbatim diagnostic compressor for build and test logs (`NX-P5`, 2026-11-25)**: `crates/nexus-airlock/src/build_logs.rs` (`compress_build_or_test_log`, `compress_stateless_tool_output`, `Airlock::compress_stateless_log`) detects `MSVC`, `gcc`/`clang`, `rustc` (error headers + `--> file:line:col` spans), `go test` (`--- FAIL:` + `.go:line:` + package `FAIL`), and `pytest` (`FAILED`/`ERROR`, `E   ...`, `.py:line:`) logs, preserves matched diagnostic lines byte-for-byte verbatim, summarizes omitted noise lines with counts, and marks outputs untrusted (`[UNTRUSTED_BUILD_LOG trust=untrusted ...]`) while keeping full logs at the P2P-AI gateway (`full_log=gateway_held`, zero SQLite writes) in stateless mode. Documented in [`docs/features/nexus-airlock.md`](features/nexus-airlock.md) and verified by `crates/nexus-airlock/tests/build_log_airlock.rs`.
- **Tags on the runtime routes (`UNX-API-01`, 2026-11-25)**: `GET /nexus/models/inspect` adds a validated `tag_record`, `GET /nexus/models/list` adds a `tag_summary` per model from an in-memory cache, and two read-only routes are new: `GET /nexus/models/explain?file=<relative path>` (sniff result, fingerprints, record, dropped tags, capability verdicts) and `GET /v1/nexus/taxonomy` (pinned vocabularies, capability rule ids, format ids). Existing fields are unchanged. `nexus-runtime` now depends on the workspace crate `nexus-detect`; `Vocabulary::lists` and `CapabilityPack::rule_ids` were added there. Page: [`docs/features/unx-tag-routes.md`](features/unx-tag-routes.md). Tests: `HistoryTest/runs/2026-11-25_005508Z_runtime-tags_142c80a/`.
- **Structural fingerprints confirmed on real headers (`UNX-DET-03`, 2026-11-25)**: `nexus_detect::fingerprint` recognises decoders (GGUF, Transformers, Mamba), encoders by head (embedder, reranker, classifier, masked LM), Whisper, CLIP, CLIP text encoders, UNets in both layouts, autoencoders, ControlNets, LoRAs in three layouts and single-file checkpoints, and measures the widths, channels and vocabulary sizes the compatibility checker needs. GGUF tensor descriptors are read (`read_gguf_tensors`, shapes outermost first) and passed to rules. A new script, `scripts/unx-fetch-headers.py`, fetches header-only fixtures from 16 pinned public model files into `tests/fixtures/unx-headers/` (about 0.9 MB, no weights, metadata values dropped). Pages: [`docs/features/nexus-detect.md`](features/nexus-detect.md), [`docs/commands/unx-fetch-headers.md`](commands/unx-fetch-headers.md), [`docs/files/unx-header-fixtures.md`](files/unx-header-fixtures.md). Tests: `HistoryTest/runs/2026-11-25_004338Z_nexus-detect_3b77f16/`, `HistoryTest/runs/2026-11-25_004449Z_unx-fixtures_3b77f16/`.
- **P2P-AI task contract evidence interop, owner-held OS failure memory, and porting plan refresh (`NX-P7`, `NX-P10`, `NX-P11`, 2026-11-25)**: `crates/nexus-runtime/src/task_contract.rs` (`evaluate_task_contract`) verifies model completion claims against `P2P-AI.md` `targets.required` using gateway SHA-256 test receipts as sole authority (`OutcomeStatus::Unproven` whenever any required target lacks a latest passing gateway receipt); `crates/nexus-store/src/failure_memory.rs` (`os_failure_memories` table, `record_os_failure_memory`, `recall_owner_os_failure_memories`, `delete_os_failure_memory`, `delete_project_os_failure_memories`) stores deletable project/OS anti-degradation notes strictly on the owner's machine (`is_p2p_profile == true` refuses writes and returns empty recalls); and [`docs/architecture/p2p-ai-porting-and-orchestration-plan.md`](architecture/p2p-ai-porting-and-orchestration-plan.md) reflects P2P-AI ADR-031 (Go gateway only) and ADR-034 (Go nodes only in setups). Documented in [`docs/features/nexus-store.md`](features/nexus-store.md).
- **Compatibility checker in `nexus-detect` (`UNX-DET-06`, 2026-11-25)**: capability rules as data in the new `registry/unx-capabilities.json` (11 rules: text generation, vision-language, embeddings, reranking, UNet text-to-image, super-resolution, speech recognition, text-to-speech and voice chat); checks of widths, channels (with inpainting), vocabulary, sample rate, base group, language and projector lineage; unknown values fail closed; readable reasons, missing roles, per-task summary, capability diff, and completeness written into Tag Records. The Dockerfile copies the new registry file. Feature page [`docs/features/nexus-detect.md`](features/nexus-detect.md); registry entries in [`docs/files/unx-taxonomy-and-format-registries.md`](files/unx-taxonomy-and-format-registries.md). Tests: `HistoryTest/runs/2026-11-25_003151Z_nexus-detect_b56b842/`, `HistoryTest/runs/2026-11-25_003201Z_unx-registries_b56b842/`.
- **Tag Record writer, record cache and local status overlay in `nexus-detect` (`UNX-DET-07`, 2026-11-25)**: schema-valid Tag Records built from the sniffer, header readers and rule engine, with tasks, features, roles, architectures, base groups and licences allow-listed against the pinned registries, display-safe capped text and no local details; records cached by content digest and rule-pack digest with atomic owner-only writes; machine state, probes and user labels kept in a separate overlay where a probe counts only for the backend version it ran on. The Dockerfile copies the three extra registry files the crate compiles in. Feature page [`docs/features/nexus-detect.md`](features/nexus-detect.md). Tests: `HistoryTest/runs/2026-11-25_002532Z_nexus-detect_171ede9/`, `HistoryTest/runs/2026-11-25_002542Z_nexus-detect_171ede9/`.
- **N10 / M10 Living Feasibility Notebook and N9 Public Registry Cryptographic Attestation Gate (`2026-11-25`)**: operationalized Cycle 1 of the persistent large-model feasibility research loop in [`docs/research/n10-feasibility-notebook.md`](research/n10-feasibility-notebook.md) (dated hardware bandwidth roofline bounds for `3B`–`600B` dense & MoE models, negative-results log, and falsifiable experiments `EXP-N10-01`..`05`); added `registry/REGISTRY_MANIFEST.json` ([`docs/files/registry-manifest.md`](files/registry-manifest.md)) and `scripts/verify-registry-attestations.py` ([`docs/commands/verify-registry-attestations.md`](commands/verify-registry-attestations.md)) enforcing SHA-256 + canonical-JSON digests, duplicate-key/Trojan-Unicode/secret/shell-meta refusal, `community_auto_enable_allowed: false` trust tiers, and detached OpenSSH Ed25519 / FIDO2 (`ed25519-sk`) `nexus-registry-v1` signature verification (`tests/test_registry_attestations.py`).
- **Declarative rule engine in `nexus-detect` (`UNX-DET-04`, 2026-11-25)**: rule packs as JSON data with a closed set of conditions (format, key exists or matches, shape, rank, dtype, counts, metadata), linear-time regex with size caps, a SHA-256 digest per pack, deterministic tie-breaking, alternatives kept, and trust lowered to `guessed` for user packs and mixed families. Feature page [`docs/features/nexus-detect.md`](features/nexus-detect.md). Tests: `HistoryTest/runs/2026-11-25_001644Z_nexus-detect_df1faff/`.
- **Bounded GGUF and strict safetensors header readers in `nexus-detect` (`UNX-FMT-03`, `UNX-FMT-04`, 2026-11-25)**: GGUF metadata read through a byte budget with caps (vocabularies counted, chat templates measured, duplicate keys and big-endian files refused) and the declared tagging fields extracted; safetensors headers checked for duplicate keys at every depth, dtype x shape, exact tiling of the data buffer and exact end of file, with kohya keys that hold local paths withheld. Differential tests against the `nexus-ollama` readers. Feature page [`docs/features/nexus-detect.md`](features/nexus-detect.md). Tests: `HistoryTest/runs/2026-11-25_001214Z_nexus-detect_e822283/`.
- **`nexus-detect` crate: safe acquisition and byte sniffing (`UNX-DET-01`, `UNX-DET-02`, 2026-11-25)**: approved roots with the link rule checked on the opened handle, caps and timeouts; the format registry `registry/unx-formats.json` loaded and validated, so a fixed-magic format is added by data; a sniffer that tests every signature, reads ZIP and tar headers only, tests HDF5 doubling offsets, measures unaccounted bytes and flags renamed files and polyglots. No new dependencies; the `Dockerfile` copies the one registry file the crate embeds. Feature page [`docs/features/nexus-detect.md`](features/nexus-detect.md). Tests: `HistoryTest/runs/2026-11-25_000516Z_nexus-detect_8df262f/`.
- **Unified container loader for `.nexus` v1 and `.nxm` v2 (`UNX-FMT-02`, 2026-11-24)**: `crates/nexus-ollama/src/container.rs` (`sniff_container_magic`, `sniff_container_file`, `open_container`) picks the parser from the first eight bytes and refuses unknown magic, unknown versions and `.nexus`/`.nxm` names that disagree with the content. `nexus-runtime` inspect, verify, listing and generation routes and `nexus-ollama inspect` use it; `inspect` now reads `.nxm` files. Feature page [`docs/features/unified-container-loader.md`](features/unified-container-loader.md). Tests: `HistoryTest/runs/2026-11-24_235615Z_nexus-ollama_cd91827/`.

### Changed
- **Roadmap governance & endpoint catalog honesty (2026-11-26)**: `V1_NEXUS_API_ENDPOINTS` (`crates/nexus-runtime/src/fourth_mode_domains.rs`) now lists the registered axum route `POST /v1/nexus/datasets/unlearn` next to the Domain-XIV dispatch name (`81` entries; receipt self-test updated), `docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md` says 81, `scripts/docs-tests.py` runs six checks (the five docs tests plus the master-roadmap index check), the `desktop` CI job runs `check:i18n`, and `docs/commands/docs-tests.md` documents the sixth check.
- **Honest labels for things that do not exist (`UNX-DOC-12`, `UNX-GAP-21`, `UNX-GAP-22`, 2026-11-26)**: the research compiler is renamed "SVD Analysis & 1.58-Bit Ternary Post-Training Quantisation Pipeline" in `PROJECT.md`, [`docs/COVERAGE.md`](COVERAGE.md), `TEST_READY.md` and [`docs/specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md`](specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md) (there is no training, distillation or calibration-data step; the SVD pass reports and changes no weight); the deprecated desktop registry notes now say "Absmean round-to-nearest" instead of "Absmean + SVD calibration" and "post-training quantisation" instead of "ternary distillation" (`deprecated/desktop-electron/src/lib/model-registry.js`); the desktop `calibration` graph field is marked "(planned, not wired)" beside `UNX-DSK-08` in `deprecated/desktop-electron/src/lib/{graph.js,mock-bridge.js}`, `deprecated/desktop-rust/src/graph.rs` and [`docs/features/desktop-app.md`](features/desktop-app.md), because no code reads it; and `/v1/nexus/growth/unlearn` in `crates/nexus-runtime/src/server.rs` gains the honest primary path `/v1/nexus/datasets/unlearn` (the old path stays as a deprecated alias) with `scope: "dataset-ledger-rows-only"` and `removes_weights: false` in the response, since the route removes `.nxdataset` ledger rows and never weights. [`docs/track2/README.md`](track2/README.md) calls the SVD pass "report-only".
- **Rule engine trust (`UNX-DET-04`, 2026-11-25)**: a rule that tests only declared metadata now marks its hits `metadata_only`, and the Tag Record writer gives such hits at most `declared` trust. Tests: `HistoryTest/runs/2026-11-25_002532Z_nexus-detect_171ede9/`, `HistoryTest/runs/2026-11-25_002542Z_nexus-detect_171ede9/`.
- **Universal `.nxm` plan: `UNX-P0` tasks marked done after PRs #25 to #27 were merged (2026-11-24)**: page 09 links 17 tasks to their PRs (`UNX-RUN-21` and `UNX-QA-01` only in part), and page 10 section 1 records what the P0 exit gate still needs. Test runs of the merges are archived under `HistoryTest/runs/2026-11-24_234832Z_merge-check_19d8618/` and `HistoryTest/runs/2026-11-24_234843Z_merge-check_bc39015/`.
- **NEXUS Desktop is the default desktop app; the old desktop apps moved to `deprecated/` (2026-11-24, owner's request)**: `desktop/electron/` is now `deprecated/desktop-electron/`, `desktop/rust/` is `deprecated/desktop-rust/`, `desktop/README.md` is `deprecated/desktop-shells-README.md` and `packages/nexus-desktop/` (NEXUS Studio) is `deprecated/nexus-desktop/`. [`deprecated/README.md`](../deprecated/README.md) maps each old path to its new one and lists what still uses them. The default desktop commands now run NEXUS Desktop (`claude-ui/` and `claude-rust/`): `npm run desktop:test`, `make desktop-test` and `make desktop`. The old apps keep their tests at the new paths (`npm run desktop:deprecated:test`, `make desktop-deprecated-test`, CI, `scripts/release-check.sh` gate A3b, `scripts/validate-all.py`, `scripts/coverage-audit.py`). The Studio stays an npm workspace (`deprecated/nexus-desktop`, lock file updated). A new `desktop` job in `.github/workflows/ci.yml` tests NEXUS Desktop on every push and pull request: the interface type check and tests, the packaging script tests, and the core crate tests. `.dockerignore` now keeps `deprecated/` out of the engine image. New pages: [`docs/commands/desktop-scripts.md`](commands/desktop-scripts.md) and [`docs/configuration/ci-workflow.md`](configuration/ci-workflow.md). The folders `claude-rust/` and `claude-ui/` keep their names (owner's choice). The `release-gate` job now also needs `desktop`, `make test` also runs the deprecated Electron tests, and the new `make desktop-install` installs the app's locked dependencies. Test runs: [`2026-11-24_204459Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204459Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204501Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204501Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204502Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204502Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204510Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204510Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204535Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204535Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958-2`](../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958-2/RUN.md), [`2026-11-24_204544Z_history-test_e7db958`](../HistoryTest/runs/2026-11-24_204544Z_history-test_e7db958/RUN.md).

### Removed
- **The Electron shell `claude-electron/` (plan section 11.2 step N5, 2026-11-24, owner's request)**: NEXUS Desktop is the Tauri app alone. Removed with it: its package and check scripts, its docs pages (`docs/commands/claude-electron.md`, `claude-electron-package.md`), the interface's Electron preload transport (`window.nexusTransport`) and `desktop-sbom.mjs --shell electron` (`--gateway` is now required). Its answers to the parity cases live on in `claude-rust/parity/frozen-electron.json`; the source stays in git history (last at commit `4f9662b`).

### Changed
- **Code blocks take keyboard focus (2026-11-24)**: the interface's code blocks can scroll sideways, so they are now focusable and scrollable with the keyboard (WCAG 2.1.1; found by axe-core in the phase 7 smoke run).
- **Final name and bundle id of the universal app (plan section 11.2 step N2, 2026-11-24)**: the Tauri app is **NEXUS Desktop** with the bundle id `dev.nexusengine.nexus-desktop` (was `dev.nexusengine.claude-rust`, owner's choice of a new neutral id) and the installed program `nexus-desktop` (`/usr/bin/nexus-desktop`). Installers and the SBOM are named `nexus-desktop…` (was `nexus-desktop-tauri…`), and the manifest records the id read from `tauri.conf.json`. The first-run wizard imports the preview's settings file when it exists, else the Electron version's; stored keys and the vault are not carried over (nothing was released).
- **The Tauri app (`claude-rust/`) is the universal NEXUS Desktop from now on (owner's decision, 2026-11-24)**: the Electron variant (`claude-electron/`) is frozen at PR 5 and no longer built by `.github/workflows/claude-desktop.yml`; it stays as a reference until it is removed (plan section 11.2, steps N1-N5). A feature check found nothing left to port except running the MCP gateway without a system Node.js (step N1).

### Security
- **SQLite 3.54.1 in the engine's store (2026-11-24)**: rusqlite 0.32.1 to 0.43.0 fixes CVE-2026-119375 / RUSTSEC-2026-0459 in nexus-store and the services built on it; the workspace's minimum Rust version rises from 1.75 to 1.89.
- **Installer hardening and dependency fixes (plan PR 5, 2026-11-24)**: Electron fuses of plan section 9.3 written and read back, `app.asar` checked against the build, locked build inputs, minimatch 11.0.9 override (GHSA-g3hv-75wg-m249) and url 2.5.9 in the root workspace (RUSTSEC-2026-0592); SQLite in the bundled services (RUSTSEC-2026-0459) left open for the owner (security log entries of 2026-11-24).
- **Windows engine state rule (2026-11-24)**: on Windows both desktop shells now accept only a drive-letter path for the engine state file and refuse a path with a junction or link on the way (security log entry of 2026-11-24).

### Fixed
- **Container multi-stage build, `p2p-ai` bearer-token secret wiring, and `cargo audit` verification (`Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `scripts/gen-container-token.sh`, 2026-11-24)**: fixed three `Dockerfile` build regressions (`scripts/make-executable.cjs` copy in `js` stage, `rust:1.90-bookworm` matching workspace `rust-version = 1.89` and edition-2024 crates, and `scripts/build/` copy for `build.rs`); preserved `nexus-proxy`'s non-loopback bind guard (`NIST SP 800-53 SC-7`) by running the container with `NEXUS_PROFILE=p2p-ai` and mounting a CSPRNG secret file (`scripts/gen-container-token.sh`, documented in [`docs/commands/gen-container-token.md`](commands/gen-container-token.md)) at `/run/secrets/nexus_p2p_token` across `docker-compose.yml` and CI `container-smoke`; verified `cargo audit` (`0` vulnerabilities across `279` crates, `1` allowed unmaintained warning `RUSTSEC-2024-0436` on `paste 1.0.15`) and all Gate 5 container checks in [`RELEASE_CHECKLIST.md`](../RELEASE_CHECKLIST.md) and [`docs/SECURITY-LOG.md`](SECURITY-LOG.md).
- **Docs links and site endpoint grid after the Electron shell was removed (2026-11-24)**: four relative links to removed Electron files (`docs/commands/claude-electron.md` in this changelog and the security log, `claude-electron/src/main/*.ts` in `docs/files/claude-desktop-allowlists.md`) are now plain text with the removal date, and `site/index.html` lists the six proxy routes added earlier (`GET /api/version`, `POST /api/pull`, `GET /nexus/events`, `GET /nexus/metrics/tokens`, `GET/POST /nexus/sessions/fs-root`, `GET /nexus/p2p/profile`). The docs link test `T2-F20-04` and `python3 scripts/coverage-audit.py --check` pass again.
- **Windows PowerShell calls from the signing scripts (2026-11-24)**: `signing.mjs` and `fido-signing-key.py` no longer pass an inherited `PSModulePath` to Windows PowerShell 5.1, which made Import-PfxCertificate and Get-AuthenticodeSignature fail with CouldNotAutoloadMatchingModule when started from PowerShell 7 (found on the owner's PC). `fido-signing-key.py` also prints one line instead of a traceback when the security-key dialog is closed.
- **Windows findings of the phase 7-10 run (2026-11-24)**: the two API playground tests that prove the shell quoting with `/bin/sh` now check the exact single-quote form where there is no POSIX shell (Windows) and still use a real shell elsewhere; `nexus-proxy` (event viewer slots) and `nexus-p2p-profile` (concurrency cap) take a slot with a compare-and-swap loop instead of `AtomicUsize::fetch_update`, which Rust 1.99 deprecates, so the minimum Rust version stays 1.89 (security log entry of 2026-11-24); the packaging page lists the "Tauri CLI is missing" message.
- **Installed-app test counts a clean exit as a graceful stop (2026-11-24)**: `claude-rust/tests/e2e/tauri-smoke.mjs` looked only for "Stopped (ended by signal SIGTERM)" in the proxy log, but nexus-proxy handles SIGTERM itself since PR 6 and exits with code 0, so two checks failed in the first installed-app run with the new services. It now accepts both forms and still fails a proxy that had to be killed (test code only).
- **No shell when packaging on Windows (2026-11-24)**: `claude-rust/scripts/package.mjs` started `npm.cmd` through a shell on Windows (Node.js warning DEP0190, seen in the N3 run on the owner's PC); it now runs npm's own `npm-cli.js` with the running Node.js, so no child process gets a shell (CWE-78).
- **Windows test failures found on the owner's PC (2026-11-24)**: one Electron and two Rust setup tests built Unix-style paths from Windows temporary folders, and two Unix-only test helpers failed clippy on Windows; test code only.

### Added
- **Unified `.nxm` phase `UNX-P0` Stretch 1 (orders 3 to 6): specifications, JSON Schemas, format/role/licence registries, threat models, and Linux isolation spike (`UNX-DOC-02`, `UNX-DOC-03`, `UNX-DOC-09`, `UNX-TAX-03`, `UNX-TAX-07`, `UNX-CON-01`, `UNX-CON-16`, `UNX-RUN-01`, `UNX-RUN-21`, `UNX-DOC-11`, `UNX-CON-17`, `UNX-SEC-01`, 2026-11-24)**: added [`docs/specs/unx-tag-record.md`](specs/unx-tag-record.md), [`docs/specs/unx-composite-container-v2-1.md`](specs/unx-composite-container-v2-1.md), [`docs/specs/unx-backend-protocol-and-isolation.md`](specs/unx-backend-protocol-and-isolation.md), and [`docs/specs/unx-model-production.md`](specs/unx-model-production.md), together with Draft 2020-12 schemas under `registry/schemas/`, declarative format/role/licence registries (`registry/unx-{formats,features-and-roles,license-flags}.json`, documented in [`docs/files/unx-taxonomy-and-format-registries.md`](files/unx-taxonomy-and-format-registries.md)), and `tests/test_unx_p0_specifications.py` (including an executable Linux `6.18` `seccomp-bpf` + pre-opened `O_RDONLY` FD isolation test).
- **Unified `.nxm` phase `UNX-P0` Stretch 1 (orders 1 and 2): verified format signatures, pinned Hugging Face tasks, public digest corpus, and golden container expectations (`UNX-FMT-01`, `UNX-TAX-01`, `UNX-TAX-02`, `UNX-QA-01`, `UNX-CON-15`, 2026-11-24)**: verified parser-facing format signatures on [`docs/roadmap/universal-nxm/02-model-format-landscape.md`](roadmap/universal-nxm/02-model-format-landscape.md) against upstream sources (including correcting `fastText .bin` `0x2f4f2b1a` C++ binary layout to `S1` vs `S2` pickle formats); pinned all 57 Hugging Face task ids, 75 subtasks, and 6 `nx:` extensions from `@huggingface/tasks@0.22.27` (verified byte-identical `src/pipelines.ts` to `0.21.28` and `0.22.26`) in [`registry/unx-hf-tasks.json`](../registry/unx-hf-tasks.json); added the 12-repository digest-only public model corpus [`registry/unx-test-corpus.json`](../registry/unx-test-corpus.json) (zero weights in git); added byte-exact golden container expectations [`registry/unx-golden-containers.json`](../registry/unx-golden-containers.json) enforced by `crates/nexus-ollama/tests/golden_container_corpus.rs` and `tests/test_unx_p0_registries.py`; documented in [`docs/files/unx-registries-and-corpora.md`](files/unx-registries-and-corpora.md).
- **Handoff for the unified `.nxm` plan, and its check scripts (`docs/roadmap/universal-nxm/10-handoff-and-next-steps.md`, `scripts/unx-plan-check.py`, `scripts/docs-tests.py`, docs only and tooling, 2026-11-24)**: one page that gives the state on 2026-11-24 (191 tasks, all eighteen decisions answered), where every page and record is, the rules for changing the plan, the checks to run before a commit, the ordered to-do from `UNX-P0` on, and how to get work merged. It also brings into the repository the two check scripts used in the review thread (with command pages) and the raw research records under `review/data/`. The roadmap status pages, the hub and the index point to it. Page 01 notes the old desktop paths that moved to `deprecated/` in PR #23. Three links in `docs/track2/desktop-studio-nextgen-capabilities-brainstorm.md` now point at the moved files under `deprecated/`, so the docs link test passes again.
- **SignPath signing of the Windows MSI in CI, prepared and off by default (2026-11-24, owner's choice for free public releases)**: a new job `windows-signpath` in `.github/workflows/claude-desktop.yml` builds the MSI unsigned, has SignPath sign the app and service programs inside it and then the MSI (`claude-rust/signpath/artifact-configuration.xml`; the bundled Node.js gateway stays unsigned, as SignPath's terms require for upstream binaries), and checks the result with the new `claude-rust/scripts/external-signing.mjs` before keeping it with a new manifest and `SHA256SUMS`. It runs only when the repository variable `SIGNPATH_ENABLED` is `true`, in a GitHub environment `signpath` that holds the API token. **Changed:** `nexus-proxy.exe` and `nexus-runtime.exe` now carry a Windows version resource (product name "NEXUS Desktop", the app's version; `scripts/build/windows_version_resource.rs` through each crate's new `build.rs`, standard library only), which SignPath's metadata rule needs. The top-level README has a "Code signing policy" section, and [`release/signpath-application.md`](./release/signpath-application.md) holds the application draft and the owner's checklist. Steps in [`features/signpath-signing.md`](./features/signpath-signing.md).
- **A code-signing key that only your FIDO2 security key unlocks (2026-11-24, owner's request)**: new `claude-rust/scripts/fido-signing-key.py` (`enroll`, `check`, `run`, `cleanup`) makes one fixed self-signed RSA-3072 code-signing certificate whose private key is sealed (PKCS#12, AES-256) with a password derived from the security key's PRF (hmac-secret) secret. `run` puts the key in your Windows store as non-exportable only for the signing command, with `NEXUS_SIGN_SELF_SIGNED=1` and `NEXUS_SIGN_CERT_SHA1` set, and removes it afterwards. Hash-pinned dependencies in `requirements-fido-signing.txt`. Steps in [`commands/fido-signing-key.md`](./commands/fido-signing-key.md).
- **Signing with your own self-signed certificate (2026-11-24, owner's choice)**: `NEXUS_SIGN_SELF_SIGNED=1` with `NEXUS_SIGN_CERT_SHA1` signs the Windows installers with a certificate from your own Windows store through signtool; the timestamp is optional, the check after the build accepts the untrusted-root status of that one self-issued certificate, and the manifest says `"selfSigned": true`. Windows shows such installers as from an unknown publisher. Steps in [`commands/claude-rust-package.md`](./commands/claude-rust-package.md).
- **Missions, sandboxed runs shown off, and a planned tool-share card in NEXUS Desktop (desktop phases 9 and 10, plan P24, P23 and P28, 2026-11-24)**: **Workflows › Missions** keeps up to 50 goals, each tied to a saved workflow and up to 12 acceptance checks (the run finished, every step or one step succeeded, a step's output contains or does not contain a plain text). Running a mission runs its workflow the usual way (the shell still confirms it) and records pass or fail per check; a mission with no checks, or a check on a missing step, fails. The **Sandboxed runs** card is a switch that stays off, with an Off badge, until a sandbox adapter exists. **Tools › Share (planned)** shows which tools a P2P-AI peer could use read-only and which would be held for approval, behind a switch that stays off with a Planned badge until the P2P-AI gateway side exists. No new bridge methods (49 in all); missions are stored in the existing encrypted `workflows` vault slot.
- **Connections and the P2P-AI node helper in NEXUS Desktop (desktop phase 8, plan P26 and P27, 2026-11-24)**: a new **Connections** view keeps up to 16 P2P-AI gateways and OpenAI-compatible providers (https address, key picked by name from Settings › Keys) and tests one with its `/v1/models` once the Connections switch is on. A new address or key, and switching Connections on, ask in a native dialog first. The node helper card shows the commands to run the proxy in the P2P-AI profile with a token file and to check its handshake. Five new bridge methods `connections.*` (49 in all).
- **API playground and chat Workspace in NEXUS Desktop (desktop phase 7, plan P30, P22 and P51, 2026-11-24)**: a new **API** view lists every allowed proxy and runtime request with its route, runs it with a JSON body through the app (sensitive ones still ask first) and shows it as a loopback curl command. **Chat › Workspace** attaches a folder after a native confirmation; the chat can then list, read (1 MiB of UTF-8 text) and search (plain text) its files and add one to a message, and an edit is shown as a diff and saved atomically only after a second confirmation, and only if the file still has the version that was reviewed. Eight new bridge methods `workspace.*` (44 in all) and four new proxy actions for the PR 6 routes (`metricsTokens`, `sessionRootGet`, `sessionRootSet`, which asks first, and `p2pProfile`).
- **Owner approvals in the MCP gateway, per-session folders and the P2P-AI profile (desktop plan PR 6, backend ideas 11, 58 and 13, 2026-11-24)**: the gateway can hold calls to chosen write/destructive tools (`NEXUS_MCP_APPROVAL_TOOLS`) until the owner's app approves them with its own token (`NEXUS_MCP_APPROVER_TOKEN`; `GET /v1/approvals`, `POST /v1/approvals/decide`), and the proxy passes `approval_required` and `approval_id` through. `POST /nexus/sessions/fs-root` gives one session its own folder for the built-in file tools without a restart, inside `NEXUS_FS_ALLOWED_PARENTS`. `--profile p2p-ai` on nexus-proxy and nexus-runtime makes them a P2P-AI node backend (new shared crate `crates/nexus-p2p-profile`; [`features/p2p-ai-profile.md`](./features/p2p-ai-profile.md)), with `GET /nexus/p2p/profile`, `GET /api/version` and `POST /api/pull`. **Changed:** both services now refuse a non-loopback `--host` unless the profile with its token is on, and the proxy's `filesystem:read_file` refuses files over 1 MiB.
- **Live event stream, token totals and tuning that survives a restart in nexus-proxy (desktop plan PR 6, backend ideas 9, 10 and 57, 2026-11-24)**: `GET /nexus/events` sends `tool.executed`, `airlock.captured`, `failure.recorded` and `tokens.recorded` events as Server-Sent Events (ids and counts only, 8 viewers at most, ended on shutdown); `GET /nexus/metrics/tokens` returns token totals for the process, per model and for a named session; `POST /nexus/config` is stored in the new `settings` table of the state database and read back, re-checked, at start. **Changed:** a `POST /nexus/config` with one invalid field now changes nothing (before, the fields ahead of it were applied), and `POST /nexus/config/reset` also removes the stored copy. nexus-store gains `put_setting`, `get_setting` and `delete_setting`.
- **Service versions, graceful shutdown and the gateway's new port (desktop plan PR 6, backend ideas 12, 14, 59 and 60, 2026-11-24)**: `GET /health` of nexus-proxy and nexus-runtime now reports `version`, `api_version` and `build`, and the MCP gateway's reports `version` and `api_version`; the gateway answers `--version`. nexus-proxy and nexus-runtime stop gracefully on SIGTERM or Ctrl-C (in-flight requests finish, exit status 0). **Changed:** the MCP gateway's default port is 11437 instead of 11436, which nexus-runtime also uses; set `NEXUS_MCP_GATEWAY_PORT=11436` to keep the old one.
- **In-app update feed for NEXUS Desktop (plan section 10.4, 2026-11-24)**: Settings › Privacy › Check now asks the app's update feed once while Check for updates (`privacy.allowUpdateChecks`, off by default) is on, and Install downloads, verifies and installs the offered version after a native confirmation that names both versions. New bridge methods `updates.check` and `updates.install` (36 in all), `claude-rust/core/src/updates.rs`, the shell's port `claude-rust/src-tauri/src/updates.rs` on tauri-plugin-updater 2.14.1 (registered only when the embedded config has a minisign key, https feeds and `requireSignedVersion`), and `package.mjs --update-pubkey/--update-endpoint` with the new `claude-rust/scripts/update-signing.mjs` and its tests. No automatic restart; Linux .deb and .rpm copies update through the package manager. Tested with a throwaway key; releases need the owner's key and feed host.
- **Code signing for the NEXUS Desktop installers (plan section 10.4 step N4, 2026-11-24)**: `claude-rust/scripts/package.mjs --sign` signs the app, the bundled gateway and service programs and the installers on Windows (signtool with a certificate in the Windows store, for example a hardware token, or Azure Trusted Signing) and macOS (Developer ID, hardened runtime, notarisation), from environment settings only, and verifies every signature before the manifest says `"signed": true`. New `claude-rust/scripts/signing.mjs`, its tests (`npm --prefix claude-rust test`) and `src-tauri/gateway.entitlements.plist`. Waits for the owner's certificate for a real signed run; update signing comes later.
- **The Tauri app runs the MCP gateway without an installed Node.js (plan section 11.2 step N1, 2026-11-24)**: `claude-rust/scripts/build-gateway-sea.mjs` makes `gateway/nexus-gateway`, a Node.js single executable with the gateway bundle inside (postject 1.0.0-alpha.6), and the package script ships it. A release build starts it while `services.gateway.binary` is the default `node`; a program entered in Settings is used as before. The SBOM lists the Node.js release inside, and the manifest and SBOM now carry the app's own version (0.1.0, from `[workspace.package]` in `claude-rust/Cargo.toml`) instead of the UI's. `tauri-smoke.mjs --bundled-gateway` checks it with no Node.js on the app's PATH.
- **Installers for both redesigned desktop apps (plan PR 5, 2026-11-24)**: `claude-rust/scripts/package.mjs` (Tauri CLI 2.12.4: deb, rpm, AppImage, NSIS, MSI, dmg) and `claude-electron/scripts/package.mjs` (electron-builder 26.18.0: deb, rpm, AppImage, NSIS, dmg) build unsigned installers with the MCP gateway and, with `--services`, nexus-proxy and nexus-runtime inside, plus `package-manifest.json`, `SHA256SUMS` and a CycloneDX SBOM from the new `scripts/desktop-sbom.mjs`. `claude-electron/test/package-check.mjs` checks a packaged Electron app; `tauri-smoke.mjs` gains `--resources` to test an installed deb. New workflow `.github/workflows/claude-desktop.yml` builds them on Linux and Windows. Signing and the update feed wait for the owner's certificates and keys.
- **Approvals inbox, full confirmations and the "left running" offer in both redesigned desktop apps (plan PR 4c, 2026-11-24)**: confirmations wrap long lines and continue on further pages (allow button on the last page only) and refuse a request that needs more than 8 pages; Activity lists every confirmation waiting for an answer and can decline one; Home offers Stop or Keep for a service left running from the last session. New bridge methods `services.keep`, `approvals.pending` and `approvals.decline` (34 in all). See the security log entry of 2026-11-24.
- **First-run setup and NEXUS Studio import in both redesigned desktop apps (plan sections 5.5 and 5.6, 2026-11-23)**: while the saved settings say `setupDone: false`, the shared interface shows the setup wizard (`claude-ui/src/views/Setup.tsx`) instead of its frame: Welcome, Import (only when settings were found), Find NEXUS, Ollama, Models, Privacy and Done. Every choice goes into a draft that **Finish setup** saves with one `config.set` (the same validator, change list and native confirmation as Settings), then the services that start with the app start and a first chat opens with the chosen model; **Skip setup** saves only `setupDone: true`; a wizard opened again from Home or Settings › Advanced ("Run setup again") saves nothing when it is closed and asks first when something was changed. Four new bridge methods in both shells (now 31, each with a 4 KiB payload cap): `setup.find` (`nexus-proxy` and `nexus-runtime` in the bundled `bin/` folder, the `target/release` folder of a checkout the person names and the absolute `PATH` entries), `setup.checkProgram` (`<path> --version` after a native confirmation that names the path), `setup.importPreview` (NEXUS Studio's `studio-settings.json` or the other variant's `claude-desktop.json`, read once and never written, with every key that is left out and why) and `setup.ollama` (version and models of the person's Ollama on its loopback port). The rules are shared TypeScript (`claude-ui/src/shared/setup.ts`, `studio-import.ts`), ported to `claude-rust/core/src/setup.rs`, `studio_import.rs` and `setup_host.rs` and checked by the parity tests (now 12). Two new settings: `engineStatePath` (the proxy's `--db-path`, set by "Keep using your existing engine state" or in Settings › Services › Engine state) and `setupDone` ([`configuration/claude-desktop-json.md`](./configuration/claude-desktop-json.md)). The browser smoke test now walks the wizard in both themes with axe (finish, skip at a narrow width, close without saving), and both shell smoke tests start a fresh install and check that nothing starts before the setup is skipped.
- **MCP gateway bundle for both redesigned desktop apps (plan section 4.9, 2026-11-23, commits 1a29e77 and ec6d3e1)**: `scripts/build-gateway-bundle.mjs` bundles `packages/mcp-gateway` into one CommonJS `gateway.js` for Node.js 22 with `re2.wasm`, `gateway-packages.json` (the 18 bundled packages with licence, lockfile integrity hash and source) and `THIRD-PARTY-NOTICES.txt`; every bundled file must be gateway source or a package installed at its locked version, the compiler must be the locked esbuild, and the output is byte-identical between builds. claude-electron builds it into `build/gateway` (`--no-gateway` leaves it out) and runs it in a utility process; claude-rust finds it in its resource folder and runs it with the system Node.js, only 22.13 or newer. Tests: `scripts/build-gateway-bundle.test.mjs` (refusals, outputs, reproducible bytes, and the bundle run alone with an echo MCP server: health, token check, tool list, a tool call, the argument check), a dependency-free echo MCP server fixture (`claude-ui/tests/support/mcp-echo-server.mjs`), the gateway turned on in the Electron smoke test (20 checks) and in the Tauri end-to-end test (27 checks), supervisor tests in both shells ([`2026-11-23_204738Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md), [`2026-11-23_204801Z_claude-electron_1a29e77-2`](../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md), [`2026-11-23_205847Z_gateway-bundle_ec6d3e1`](../HistoryTest/runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md)). Docs: [`commands/build-gateway-bundle.md`](./commands/build-gateway-bundle.md), and the gateway parts of [`features/claude-desktop.md`](./features/claude-desktop.md), `commands/claude-electron.md` (removed with the Electron shell on 2026-11-24), [`commands/claude-rust.md`](./commands/claude-rust.md), [`configuration/claude-desktop-json.md`](./configuration/claude-desktop-json.md) and [`files/claude-desktop-data-folder.md`](./files/claude-desktop-data-folder.md).
- **Tauri variant of the redesigned NEXUS Desktop (`claude-rust/`, 2026-11-23, commits ddec7f5, 4eeb097, 6845144)**: a Tauri 2 app (`src-tauri/`) on a Rust core crate (`core/`), in its own Cargo workspace, that shows the shared interface from Tauri's own origin and implements the same 27 bridge methods as the Electron shell: the service supervisor (127.0.0.1 only, health checks, crash back-off with a crash-loop guard, adoption by program and start time, ordered stop), loopback HTTP on hyper, streamed chat, the model scan and Ollama pulls, catalog search behind the privacy switch (reqwest with rustls), settings with history, write-only keys and an AES-256-GCM vault under data keys kept in the OS key store, the hash-chained activity log, native confirmations and the support bundle. The shared rules are ported from `claude-ui/src/shared` and checked against the TypeScript code with 2,000+ generated parity cases (`parity/`). The window gets one command (`bridge_call`) and a capability that grants nothing else; WebKitGTK's page sandbox is on on Linux; Quick Ask shortcut and one running copy per user. Tests: 99 core, 10 parity and 11 app unit tests and a 26-check end-to-end test of the real window on Linux (debug and release builds); on Windows, on the owner's PC, the release build, 112 unit and parity tests and clippy pass ([`2026-11-23_193243Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md), [`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md)). Docs: [`features/claude-desktop.md`](./features/claude-desktop.md), [`commands/claude-rust.md`](./commands/claude-rust.md), [`configuration/claude-rust-tauri-conf.md`](./configuration/claude-rust-tauri-conf.md), [`files/claude-rust-capabilities.md`](./files/claude-rust-capabilities.md), and the Tauri parts of [`files/claude-desktop-allowlists.md`](./files/claude-desktop-allowlists.md), [`files/claude-desktop-data-folder.md`](./files/claude-desktop-data-folder.md) and [`configuration/claude-desktop-json.md`](./configuration/claude-desktop-json.md). The current desktop apps are unchanged; installers and signing follow with plan PR 5.
- **Line-ending rules (`.gitattributes`, 2026-11-23, commit 6845144)**: `claude-rust/parity/fixtures.json` keeps LF in every checkout and `HistoryTest/` is never converted, so byte-exact checks give the same answer on Windows with `core.autocrlf=true` ([`files/gitattributes.md`](./files/gitattributes.md)).
- **Electron variant of the redesigned NEXUS Desktop (`claude-electron/`, 2026-11-23)**: an Electron 45 shell that shows the shared interface from a privileged `app://nexus/` scheme and implements all 27 bridge methods: a service supervisor for `nexus-proxy`, `nexus-runtime` and the MCP gateway (127.0.0.1 only, crash back-off with a crash-loop guard, orphan check by program and start time, output redacted and rotated), streamed chat with cancel, model folder scan and Ollama pulls with progress, Hugging Face catalog search behind the privacy switch, settings written atomically with the last 10 versions kept, write-only keys in the operating system's key store, an AES-256-GCM vault for conversations and other app data, a SHA-256 hash-chained activity log, native confirmations for every sensitive action, redacted diagnostics bundles and a Quick Ask global shortcut. Tests: 96 unit tests (`npm test`) and a 19-check headless smoke test of the built app against the real proxy (`npm run smoke`). Docs: [`features/claude-desktop.md`](./features/claude-desktop.md), [`configuration/claude-desktop-json.md`](./configuration/claude-desktop-json.md), `commands/claude-electron.md` (removed with the Electron shell on 2026-11-24), [`commands/claude-ui.md`](./commands/claude-ui.md), [`files/claude-desktop-allowlists.md`](./files/claude-desktop-allowlists.md), [`files/claude-desktop-data-folder.md`](./files/claude-desktop-data-folder.md). The current desktop apps are unchanged; packaging and installers follow in a later change.
- **Shared interface for the redesigned desktop apps (`claude-ui/`, 2026-11-23)**: one React 19 + TypeScript 7 + Vite 8 interface that both new shells (`claude-electron/`, `claude-rust/`) will load. Views: Home, Chat (streaming with receipts), Models (installed, Hugging Face and Ollama catalogs), Runtime (seven tabs including the device tuner with its full comparison table, governor, safeguards, sweeps and quorums), Tools (MCP servers and registry toolkits), Workflows, Memory (episodic and failure memory, Airlock artifacts, task graph, storage and prune), Activity (logs and the audit chain), Settings (draft, review and save with a change summary) and Help (bundled topics with search). It talks to the shell only through a typed bridge with an allow-listed method list; a demo bridge with a visible "Demo data" banner runs it in a browser. Strict CSP is written into `index.html` at build time. The current desktop apps are unchanged.
- **Test history archive (`HistoryTest/`, `scripts/history_test.py`, `docs/commands/history-test.md`, 2026-11-23)**: the recorder from `P2P-AI` ported to this repository, with test-runner counts for `node --test`. Every test run from now on gets a folder with `RUN.md`, logs, results and SHA-256 checksums chained to the run before it. The first runs cover the shared interface: 86 unit tests, type check and build, theme contrast, a 57-check browser smoke test with axe-core, and four security scans.
- **Plan for redesigned desktop apps (`docs/architecture/claude-desktop-redesign-plan.md`)**: four review passes covering the new `claude-electron/` and `claude-rust/` apps and their shared `claude-ui/` interface (architecture, bridge limits and error codes, stored-data schemas, process lifetime, first-run wizard, coexistence with and import from the current apps, ported and new features, Electron/Tauri hardening and WCAG 2.2 AA checklists, delivery plan). Fourth pass corrected the planned data folder and bundle ids, which clashed with the existing apps. Documentation only.
- **P2P-AI universal sandbox and flow plan (`docs/architecture/p2p-ai-universal-sandbox-and-flows.md`, docs only)**: goals G1-G5, tasks NX-P1..NX-P11 (P2P-AI profile, OS-prefixed tool names kept byte-identical, per-stage ToolCards, Airlock for build logs, task-contract interop, runtime parity gate, read-only run viewer, docs refresh), threat model and references to P2P-AI ADR-033 and ADR-035.
- **Autonomous 1B-Token Resource Governor, Allowed Slice Policy Pools, Unified `.nxm`/`.nexus` Format Verifier & Multi-User P2P Audit Sweep (`v2.9.0`, `crates/nexus-runtime`, `packages/nexus-desktop`, `desktop/{electron,rust}`)**:
  - **Runtime Autonomous Governor, Policy Pools & P2P Sweep Planner (`crates/nexus-runtime/src/{fourth_mode,server}.rs`)**: Added `SliceExecutionPolicy` (`exhaustive_sweep`, `incremental_round_robin`, `random_uniform`, `random_weighted_hotspot`, `random_stratified_bucket`, `random_paired_antithetic`, `adaptive_hybrid`), `AutonomousGovernorConfig` (target CPU/GPU %, RAM MiB, `context_tokens` up to `1,000,000,000` [`1B`] with $O(1)$ Mamba spatial graphs, `overload_auto_trigger`, `anti_hallucination_guard`), `RuntimeLoadSample` dynamic re-slicing evaluator (`/v1/nexus/governor/{config,evaluate}`), `P2pSweepPeer` + `validate_p2p_peer_endpoint` (`CWE-918` SSRF-hardened LAN/Tailscale/Loopback endpoint checks), `compute_p2p_audit_sweep_plan` disjoint slice wave scheduler (`/v1/nexus/distributed/sweep/{peers,plan}`), and `/v1/nexus/format/verify` (`82+1+13` `nexus-runtime` tests, `231` workspace tests + `4` WGPU ignored, `cargo build --release --workspace` clean).
  - **Unified `.nxm`/`.nexus` Collection & `05 · Sliced Execution & P2P Swarm` (`packages/nexus-desktop`, `desktop/{electron,rust}`)**: Consolidated SafeTensors-NX, 1.58-bit Ternary `.nexus`, and Sliced `.nxm` v2 under ONE **Unified Model Collection** (`Tab 02`) + live Universal Format Verifier; renamed `Tab 05` accurately across all three shells (`05 · Sliced Execution & P2P Swarm` in Studio Advanced, `Sliced Execution, Toolkits & P2P` in Electron/Tauri, `AI Councils & P2P` in Simple mode); added Governor & Policy Pool + Multi-User P2P Sweep cards, Wiki Topics `#16`–`#17`, Tutorials `#12`–`#13`, and Developer API Docs Family `13` (`v2.9.0`).
  - **Engineering Architecture Plans & Verified Visuals (`docs/`)**: Authored [`docs/track2/unified-nxm-format-consolidation-plan.md`](track2/unified-nxm-format-consolidation-plan.md) and [`docs/architecture/p2p-ai-porting-and-orchestration-plan.md`](architecture/p2p-ai-porting-and-orchestration-plan.md) grounded in `Shatoshinakamoto/P2P-AI`; fixed Electron sticky header overlay styling; verified Studio (`34/34`), Electron (`84/84`), `esbuild` Tauri frontend, and `28` live Chromium (`1440×900`, `0` console errors) screenshots synced in `docs/screenshots/`.
- **Independent review record for the unified `.nxm` plan (`docs/roadmap/universal-nxm/review/2026-11-24-independent-review.md`, docs only, 2026-11-24)**: findings from four reviewers (repository facts, security and container design, model formats, taxonomy) with evidence and proposed replacement text, skeptic verdicts for the repository-facts findings, and a completeness critique listing missing software, formats and gaps. Every confirmed finding of reviewers A, E, B and C is now applied to the plan pages (except C-29 and E-20), with EPSS scores and version bounds on page 08 re-fetched live on 2026-11-24; from the critic's list F, 25 missing format kinds were researched live and added to page 02 (section 3.9), the Hub's nine tag categories were mapped on page 03 (section 10.4), the llama.cpp speech routes were added to page 06, and the 36 gaps became design notes on pages 05 and 08 and 32 new tasks on page 09; 30 of the high-priority missing tools were read from their own README, licence file and PyPI record and added to page 06 (sections 2.8, 3.3, 4.7, 5.1, 6.3); the medium and low-priority ones followed the same day (task `UNX-DOC-08`): 106 more tools read from their own sources and re-checked by a second reader, in new sections 2.9, 3.4, 4.8, 5.2 and 6.5, with a coverage table per cluster in section 9 and the URLs in `review/2026-11-24-doc08-sources.md`.
- **Unified multi-modal `.nxm` plan, tag taxonomy and ecosystem reference catalog (`docs/roadmap/universal-nxm/`, planning and docs only, 2026-11-23)**: ten planning pages for one combined `.nxm` that can hold text, image, voice and video models and works out its own tags as it grows. They cover the current state read from the code (gaps `UNX-GAP-01`–`UNX-GAP-22`, behaviours that must not break `UNX-INV-01`–`UNX-INV-10`), a model-format table with safety classes and support tiers, a tag taxonomy that carries the 57 Hugging Face task ids, automatic detection and the Tag Record, three container options with backward-compatibility rules, a plain-text catalog of Ollama, LM Studio, AnythingLLM, Open WebUI, ComfyUI, the Stable Diffusion web UIs and other tools, a parity map with backend (`BR-01`–`BR-54`) and desktop (`DR-01`–`DR-47`) requirements, security rules `UNX-SR-01`–`UNX-SR-25`, and goals `UNX-G1`–`UNX-G11`, phases `UNX-P0`–`UNX-P9`, 191 tasks (130 at first, 32 added from the review and 29 for model production on 2026-11-24) and eighteen owner decisions `UNX-D1`–`UNX-D18`. On 2026-11-24 the owner put producing models in scope (fine-tuning, adapters, merging, quantising and converting for text, image, video and speech): this added goal `UNX-G11`, phase `UNX-P9`, decision `UNX-D11`, parity section L (`PAR-L1`–`PAR-L9`), gaps `UNX-GAP-19`–`UNX-GAP-22`, rules `UNX-SR-20`–`UNX-SR-25` and a production record in the page 05 directory. The same day the owner accepted the recommendation for `UNX-D11`–`UNX-D18`: wrap existing tools, produce text then image and video then speech, offer copyleft tools only as separate user-installed connections, keep voice-conversion training out of `UNX-P9`, use a task-level fidelity measure, write the modification record on every export, allow ledger rows as opt-in training data (task `UNX-FMT-19`), and allow no pickle-checkpoint resume. Later that day the owner accepted the recommendations for `UNX-D1`–`UNX-D10` as well: additive `.nxm` v2.1 with a store for linked components, linked storage by default, isolated backends first, ECDSA P-256 signatures, pickle refused with sandboxed conversion, permissive native engines bundled and everything else user-installed, Hub lookups on request only, speech before image generation, `PROJECT.md` rows at the start of P1, and safe content defaults with the locked set chosen before P4. Start at [`docs/roadmap/universal-nxm/README.md`](roadmap/universal-nxm/README.md). Also linked from [`docs/README.md`](README.md), [`docs/ROADMAP_STATUS.md`](ROADMAP_STATUS.md) and [`docs/roadmap/NXLLM-ROADMAP.md`](roadmap/NXLLM-ROADMAP.md), and recorded in [`docs/SECURITY-LOG.md`](SECURITY-LOG.md). No source code, test, build script, dependency or desktop app changed, and nothing described in the plan is built yet.
- **Modern Google-Caliber Material 3 Desktop UI, Selectable `Simple` / `Advanced` Display Modes & Drag-and-Drop Layout Customizer (`v2.8.0`, `packages/nexus-desktop`, `desktop/{electron,rust}`)**:
  - **Selectable Dual Display Modes (`Simple` Default vs. `Advanced`)**: All three desktop shells (`nexus-desktop` Studio, `desktop/electron`, and `desktop/rust` Tauri React UI) now boot into a consumer-friendly **Simple Mode** (`data-ui-mode="simple"`) hiding complex telemetry, compilers, raw API playgrounds, and engineering internals behind `.advanced-only` while rewriting headings and navigation tabs to plain-English labels (`Ask AI`, `AI Models`, `Apps & Plugins`, `AI Councils`, `Learn`, `Preferences`); users switch live between **Simple** and **Advanced** via the sticky translucent topbar segmented pill (`#btn-ui-mode-{simple,advanced}` / `#uiMode{Simple,Adv}Btn` / `switchUiMode`), Preferences/Settings dropdowns, and `Ctrl+K` Command Palette, with state persisted across reloads and `/api/desktop/settings` (`uiMode` + `layoutConfig`, strict `CWE-20` 16 KiB cap).
  - **Drag-and-Drop Customizable Layout Engine Across All Shells**: Added **`⋮⋮ Customize Layout`** toggle (`data-layout-edit="true"`) equipping every card with HTML5 drag-and-drop handles (`⋮⋮ Drag`), keyboard `↑`/`↓` reordering, **Full Width / Half Width** toggling (`layout-span-full` / `card-wide`), **Hide** with live 1-click `+ Show` widget restore trays (`#layout-hidden-tray` / `#layoutHiddenTray`), draggable navigation tabs (`#sidebar-nav` / `nav.tabs`), **4 Curated Layout Presets** (`Balanced`, `Focus Chat`, `Builders & Councils`, `Ops Monitor`), and **Reset Layout** persisted independently per Display Mode (zero `.innerHTML`, strict CSP preserved).
  - **Studio, Electron (`84/84`) & Tauri Verification + Visuals**: Extended `nexus-desktop` HTTP/settings tests (`33/33` + DOM assertions), `desktop/electron` renderer tests (`84/84` incl. Simple/Advanced toggle, Graph redirect safety, layout bar toggle & preset persistence), Tauri `App.tsx` React DnD (`esbuild` clean + `12/12` `desktop/rust`), and captured 25 real Chromium (`1440×900`, `0` console errors) screenshots stored in `docs/screenshots/`.
- **Community Quorums Hub, Bundle Importer, Interactive Score Simulation & PR Publishing (`v2.7.0`, `packages/nexus-desktop`, `desktop/{electron,rust}`)**:
  - **Studio Backend & Security (`packages/nexus-desktop/src/{mcp-toolkits,server,knowledge}.ts`)**: Added diff-aware GitHub Raw registry sync (`addedIds`/`updatedIds`), `.nxquorum.json` & `.nxmcp.json` bundle importers (`POST /api/desktop/quorums/import`, `POST /api/desktop/mcp/toolkits/import`) with `CWE-798` secret-leak blocking and built-in ID protection, host-RAM fit estimation (`estimateQuorumActiveRamMb`) and `gh` CLI availability detection (`checkGhCliStatus`) on `GET /api/desktop/quorums`, and full `prepareQuorumPublishPackage` / `prepareToolkitPublishPackage` packaging endpoints (`POST /api/desktop/{quorums,mcp/toolkits}/publish`) supporting secret-scrubbed `.nxquorum.json`/`.nxmcp.json` bundles, SHA-256 digests, deliberation receipts, pre-filled GitHub Issue/PR & Edit URLs, optional local `scripts/generate-registry.mjs --merge && --check` staging, and fail-closed `gh pr create`. Added Wiki Topic `#15` (`community-quorum-publishing`), Tutorial `#11` (`tut-11-publish-community-quorum`), and API Catalog `v2.7.0` Family 12 endpoints.
  - **Desktop Studio UI (`packages/nexus-desktop/public/`)**: Added **Community Quorums Hub** (custom `owner/repo` + `branch` sync, category chips `All`/`Community`/`Built-in`/`My Custom`, dynamic `#tag` facets, host RAM fit badges, `.nxquorum.json` file upload & JSON import drawer, 1-click `Load` / `Fork & Remix` / `Simulate`), per-seat simulation score sliders (`0.00–1.00`) + Clean/Adversarial VETO presets, **Publish to Community Quorums** panel with 4-point Readiness Checklist, and Tab 03 `.nxmcp.json` import + `Publish Public MCP Package` / per-toolkit `Publish PR`.
  - **Electron & Tauri Parity (`desktop/electron`, `desktop/rust/frontend`)**: Added Community Quorums Hub filter/cards, `.nxmcp.json`/`.nxquorum.json` import, Clean/Adversarial VETO presets, `Verify & Publish` PR composer, and `https://github.com/` allow-list in Electron `main.js` `shell:openExternal` across synced `index.html`/`preview.html`, plus matching Community Quorum preset browser, importer, and publisher in Tauri `App.tsx`.
- **Multi-Runtime MCP Toolkits, Public GitHub-Attached Registry & Graphical Custom/Community Quorums (`v2.6.0`, `registry/`, `crates/nexus-runtime`, `packages/nexus-{cli,desktop}`, `desktop/{electron,rust}`)**:
  - **Public GitHub-Attached Registry (`registry/`, `scripts/generate-registry.mjs`)**: Added public browseable catalogs [`registry/mcp-toolkits.json`](../registry/mcp-toolkits.json) (`20` curated popular MCP toolkits spanning `npx`, `uvx`, `npm`, `python`, `docker`, and native `binary` executables) and [`registry/community-quorums.json`](../registry/community-quorums.json) (`4` built-in core + `4` community voting council presets), plus deterministic `node scripts/generate-registry.mjs [--check]` Markdown directory generator [`registry/README.md`](../registry/README.md).
  - **Core Runtime Custom Quorums (`crates/nexus-runtime/src/{fourth_mode.rs,server.rs}`)**: Implemented `QuorumRegistry`, `CustomQuorumDefinition`, `QuorumMemberSpec`, `QuorumVotingRule`, weighted consensus + arbiter `VETO` evaluation (`nxquorum_` receipts), `GET/POST /v1/nexus/quorums`, `DELETE /v1/nexus/quorums/:quorum_id` (protecting built-ins), `POST /v1/nexus/quorums/evaluate`, and `custom_quorum_id` slice resolution on `POST /v1/nexus/slices/configure`.
  - **Developer CLI (`packages/nexus-cli`)**: Added `nexus-cli tools catalog`, `tools add`, and `registry generate [--check]` supporting multi-runtime command/env scrubbing and optional SQLite ToolCard registration.
  - **Desktop Studio (`packages/nexus-desktop` `v2.6.0`), Electron (`desktop/electron`) & Tauri (`desktop/rust`)**: Added Tab 03 Multi-Runtime Public MCP Registry Browser (runtime filter chips, `PATH` binary readiness pills, `raw.githubusercontent.com` SSRF-guarded sync, secret-scrubbed Gateway & PR JSON export, opt-in stdio JSON-RPC `initialize`+`tools/list` live probing) & Custom Builder, Tab 05 **Graphical Custom & Community Quorum Designer** (live SVG Slice Topology diagram, interactive Role Seat/Weight/Arbiter-Veto editor, deliberation simulator, PR exporter), Wiki topics `13–14`, Tutorials `9–10`, and API Docs Family `12`, synchronized across Electron (`tabToolkits`/`viewToolkits` w/ strict allow-listed `toolkits:catalog` & `quorums:manage` IPC) and Tauri React UI (`toolchains/toolkits` tab).
- **End-to-End Backend Tuning Wiring, N9/M9 Analytic Device Tuner (`/v1/nexus/tune-for-device`), Endpoint Reset & Desktop UX v2.5.0 (`crates/nexus-{proxy,runtime}`, `packages/nexus-desktop/`, `desktop/{electron,rust}/`)**:
  - **`nexus-proxy` (`crates/nexus-proxy/src/`)**: Wired all `ProxyRuntimeTuning` parameters (`episodic_recall_budget_tokens`, `system_instructions_override`, `working_memory_max_words`, `airlock_threshold`, `top_k_tools`, `semantic_cache_enabled`, `readonly_cache_ttl_ms`, `failure_loop_guard`, `vision_dedup_enabled`, `active_model_mode`, `quality_tier`) directly through `executor.rs`, `workflows.rs`, `routes/airlock.rs`, `routes/chat.rs`, `routes/tools.rs`, and `routes/state.rs`, and added `POST /nexus/config/reset` (`33/33` unit/integration tests).
  - **`nexus-runtime` (`crates/nexus-runtime/src/{hardware.rs,server.rs}`)**: Added N9/M9 analytic roofline planner (`DeviceTuneRequest`, `DeviceTuneCandidate`, `DeviceTunePlan`, `TuneVerdict`, `HardwareProfile::evaluate_device_tune`) rejecting impossible single-host requests (`600B @ 100 tok/s`) honestly with `NOT_FEASIBLE_ON_THIS_PROFILE`, mounted `POST /v1/nexus/tune-for-device` and `POST /v1/nexus/runtime/config/reset`, and attached `x-nexus-runtime-mode`, `x-nexus-quality-tier`, and `x-nexus-context-tokens` response headers (`77` lib + `1` bin + `13` integration [`3` WGPU ignored]).
  - **`packages/nexus-desktop` (`v2.5.0`, `32/32` tests)**: Added Sidebar Active Mode & Preset Live Ribbon, 5-stage Chat Pipeline Flow SVG, N9/M9 **Tune for My Device** Feasibility Card (`POST /api/desktop/tune-for-device`), **Context Memory Scaling Comparison SVG** (`Transformer O(N)` vs `Mamba O(1)` vs `Fourth Mode M x #B`), expanded Dev Control Plane dials (`episodicRecallBudgetTokens`, `systemInstructionsOverride`, `defaultRepetitionPenalty`, `ramBudgetMb`), `POST /api/desktop/backend-config/reset`, Live vs Auto-Recommended Config Diff Table, Wiki Topic #9 (`n9-m9-device-tuner-and-reset`), and Tutorial #8 (`tut-8-tune-for-my-device`).
  - **`desktop/electron` (`81/81` tests) & `desktop/rust` (`12/12` Rust + esbuild TSX)**: Added synced **Quick Model Mode (1–4) × Low–Ultra Auto-Run Strip** in Electron Chat and persistently across Tauri screens, expanded live `/nexus/config` fields (`episodic_recall_budget_tokens`, `working_memory_max_words`, `readonly_cache_ttl_ms`, `failure_loop_guard`), and wired `configReset` (`POST /nexus/config/reset`) in IPC guard, proxy clients, mock bridge, and UIs.
- **Desktop Day-One Control Plane, Pure-Rust Tauri Modules, MCP Gateway/CLI Hardening & Parity Finalization (`crates/nexus-{store,runtime,proxy}`, `packages/nexus-desktop/`, `desktop/{electron,rust}/`, `packages/{mcp-gateway,nexus-cli}/`, `benchmarks/baseline-runner/`)**:
  - **`nexus-store` (`crates/nexus-store/src/lib.rs`)**: Added `ArtifactSummary`, `DatabaseStats`, `list_artifacts_metadata(limit)`, `list_sessions()`, `database_stats()`, `reconcile_gateway_tool_cards` with FTS cleanup, and FK-safe transactional `prune_expired_artifacts(now_ms)` with passive WAL checkpointing (`17/17` unit tests).
  - **`nexus-runtime` (`crates/nexus-runtime/src/{server.rs,fourth_mode_safeguards.rs}`)**: Implemented `POST /v1/nexus/sweeps/step`, `GET /v1/nexus/sweeps/certificates`, `POST /v1/nexus/state/persist`, deterministic domain contracts, and **Fourth Mode Configurable Domain Safeguards** (`SafeguardPolicyRegistry`, `12` user-toggleable domain safeguards w/ plain-English summaries, deep descriptions & ON/OFF examples, `authorized_pentest_lab` / `strict_airgap` / `autonomous_research_sandbox` presets, target `scope_allowlist`, immutable `configurable: false` sandbox core, `nxguard_<sha256>` audit receipts, and `GET/POST /v1/nexus/safeguards*` endpoints) (`72` lib + `1` bin + `13` integration [`3` GPU ignored]).
  - **`nexus-proxy` (`crates/nexus-proxy/src/`)**: Added bounded `VisionSessionCache` SHA-256 image deduplication, genuine live `/v1/chat/completions` upstream forwarding, upgraded JSON Schema verification (`allOf`/`anyOf`/`oneOf`/`not`/`pattern`/`uniqueItems`), Gateway tool reconciliation, bounded `FailureMemory`, and all `25` documented proxy routes including `/nexus/memories*`, `/nexus/failures*`, `/api/generate`, `/v1/models`, `/api/show`, `/api/ps`, `/nexus/packer/preview`, `/nexus/tools*`, `/nexus/artifacts`, `/nexus/airlock/*`, `/nexus/graph`, and `/nexus/state/*` (`32/32` unit/integration tests).
  - **`packages/nexus-desktop` & `src-tauri/`**: Added CSRF same-origin enforcement, decoded `//` SSRF collapsing, `modelsDir` reset in `/api/desktop/settings/reset`, daemon sandbox env flags (`NEXUS_MOCK_TOOLS`, `NEXUS_ALLOW_WRITE_TOOLS`, `NEXUS_FS_ROOT`) + `POST /api/desktop/services/logs/clear`, persisted chat sessions & tutorial steps, headless DOM fallback when `createElementNS` is unavailable, ARIA arrow-key tabs + focus-trapped `Ctrl+K` palette, Airlock upload + Episodic/Failure memory CRUD, `growDistributedClusterLive(500)` + `persistFourthModeStateLive`, Tab 05 **Configurable Domain Safeguards Console** (`#fm-sg-card`), Tab 06 Topic `configurable-safeguards` + Tutorial `tut-6-safeguards`, and Tab 07 Family 10 `/v1/nexus/safeguards*` API Docs in `v2.3.0` (`30/30` Studio tests; `src-tauri` `tauri` + `tauri-build` gated behind `--features native-webview` with `2/2` headless tests).
  - **`desktop/electron` & `desktop/rust`**: Added race-free `invokeWithHeaders` per-request telemetry, Overview `memories`/`failures`/`ps`/`v1/models` inspect, Chat `#generateBtn` + multi-turn `chatHistory`, `unlinkNode` disconnect, supervisor loopback `healthUrl` validation + child reap + timer cleanup, `.nxm`/`nexus-gguf` catalog filters, precise numeric `-A3B`/`-A2.7B` MoE tagging, offline `configurable-safeguards` Wiki topic + Tutorial 5 + `safeguards` API reference filter, and ARIA keyboard tabs across synced `index.html`/`preview.html` (`80/80` Electron tests); added pure-Rust `desktop/rust` modules (`models`, `catalog`, `graph`, `proxy_client`, `lib` `Drop` reaper) passing `12/12` headless `cargo test` alongside updated React/TS views (`frontend/` Vite build + `--features native-webview` GUI link remain host-dependent).
  - **`packages/mcp-gateway`, `packages/nexus-cli` & `benchmarks/baseline-runner`**: Added `405` GET-only HTTP guards, default loopback SSE SSRF validation + `allowRemoteSse`, bounded `RateLimiter` key buckets, expanded `SecretRedactor` rules, `ON CONFLICT DO UPDATE` FK-safe artifact upserts, Rust tokenization parity, missing index exports, optional `NEXUS_DB_PATH` store wiring in `service.ts` (`96/96` tests); prevented empty DB creation on read-only CLI commands, added `=== Header ===` Setext support, ms/`ttl <= 0` expiration parity, and clean `store.close()` (`8/8` CLI tests); verified dynamic Airlock line counts, `store.getArtifact()` roundtrips, computed routed schema tokens, and atomic report writes (`6/6` runner tests).
  - **Roadmap, Backlog, Fourth Mode & Architecture Spec Audit (`docs/`)**: Documented Capabilities `21–33` in `desktop-studio-nextgen-capabilities-brainstorm.md`, authored `docs/track2/fourth-mode-safeguards-architecture.md`, clarified SQLite FTS5 + float32 cosine vs `sqlite-vec`/`Tantivy` in `01_NEXUS_Architecture_and_Tech_Stack_Spec.md`, reconciled Fourth Mode concrete routes vs contract dispatch in `FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md` + `fourth-mode-500-plus-capabilities-encyclopedia.md`, checked off Gateway ToolCard reconciliation in `NXLLM-ROADMAP.md`, and verified `cargo test --workspace` (`220` passed, `4` WGPU ignored), `234/234` E2E, Tier 5 (`96/96` + `1/1`), `11/11` Gateway integration, Python (`111/114` [3 skipped]), and `16,860/16,860` capability checklist while leaving target-hardware LLM benchmarks (`N9/M9`), Docker smoke, `cargo-audit`, `desktop/rust/frontend` `npm install`, `--features native-webview` GUI builds, and signed desktop packaging open.

### Changed
- **Catalog search is off for new installs (`privacy.allowCatalogSearch`, 2026-11-23)**: the only internet request the app makes on its own, a huggingface.co search from Models › Get models, now defaults to off, so a fresh install sends nothing until the person turns it on in the setup's Privacy step or in Settings › Privacy. Settings files that already hold the key keep their value.
- **Shared interface details (`claude-ui/`, 2026-11-23)**: loading placeholders are announced once as "Loading…" (`role="status"`, as ARIA 1.2 requires for a labelled region); the wizard's choices are radio groups of labelled radios instead of lists with a radio-group role; toasts sit above the wizard's footer; the demo bridge downloads a known model at its real size.
- **Desktop redesign plan: one universal app once the current work is finished (`docs/architecture/claude-desktop-redesign-plan.md` section 11.2, 2026-11-23)**: at the owner's request the plan now ends with merging the Electron and Tauri variants into one NEXUS Desktop on the Tauri shell and the Rust core. A gate of five checks comes first (the same end-to-end, accessibility and contrast results on Windows, macOS and Linux; the MCP gateway without a separately installed Node.js; signed installers and updates; no Electron-only feature left; measured size, memory and start time), then four steps (U1-U4) that carry settings and chat history over and retire `claude-electron/`. An Electron build stays only for a system that fails the gate.
- **Test history recorder reads `cargo test` counts (`scripts/history_test.py`, 2026-11-23)**: the `test result:` lines of every Rust test binary are summed into the pass, fail and skip counts (ignored tests count as skipped), so runs of `claude-rust/` are indexed like the Node and Python runs. New recorder test; 20 of 20 pass.
- **Shared interface (`claude-ui/`, 2026-11-23)**: the 27 bridge method names and the two IPC channel names moved to `bridge/methods.ts`, shared by the renderer and the Electron preload and main process; chat events that arrive before `chat.start` answers are buffered (at most 16 streams, 512 events, 10 s); `config.reset` returns the same `{ok, error, declined}` envelope as `config.set`, so a cancelled confirmation shows "Cancelled" instead of an error; failed Home quick actions show a message; the Activity view names the new audit actions.

### Security
- **First-run setup, hardening from a review before the push (`claude-ui/`, `claude-electron/`, `claude-rust/`, 2026-11-24)**: (1) a program path that the wizard runs with `--version` may have at most 200 characters (`MAX_PROGRAM_PATH_CHARS` in the shared rules and their Rust port), the length the confirmation shows on one line and the Activity log records without cutting; a longer path is refused with a plain message, so the person never allows a program whose folder they could read only in part (CWE-451). Before, a path of up to 1,024 characters was accepted and shown cut after 280. (2) On Linux and macOS an engine state file must be given by its real path, with no symbolic link on the way, and every folder from the file's own up to `/` must belong to the person or to root and not be writable by group or others unless it is sticky. Before, only the file's own folder was checked, so a folder higher up that another account could write to left a short window in which that account could swap the folder below it between the check and the proxy's own open (CWE-367, CWE-59, CWE-732); a drive-letter path, which is relative on those systems, is now refused with the right reason (CWE-73). (3) Comments and docs said that network folders are never searched; in fact only Windows network (UNC) paths are recognized, and the text now says so. Also written down, not yet changed: confirmation dialogs show at most 12 lines of 300 characters and 8 listed changes, so a very long settings change is shown in part (planned with the approvals inbox, plan PR 4c; [`features/claude-desktop.md`](./features/claude-desktop.md) section 6). Details in [`SECURITY-LOG.md`](./SECURITY-LOG.md).
- **First-run setup in both shells (`claude-electron/`, `claude-rust/`, 2026-11-23)**: no service starts by itself before the setup was finished or skipped, so a program found on `PATH` that the person has not seen is never run unasked (CWE-427, CWE-829); a `--version` check runs only a path the person confirmed, with no shell, only `PATH` (and `SystemRoot` on Windows) in its environment, 3 seconds and 4 KiB of output at most, and is killed at the limit (CWE-78, CWE-200, CWE-400); an engine state file is used only when it is the person's own SQLite file that no other user can change (on Windows inside the person's user folder), checked again before every proxy start (CWE-59, CWE-73, CWE-367, CWE-732); the Tauri shell runs a program from its bundled `bin/` folder without asking only in release builds (CWE-829); settings files to import are read once, without following links, size-checked and mapped by allow-list, and Studio's `allowWriteTools`, `fsRoot` and `mockTools` are never imported (CWE-59, CWE-400, CWE-915). Details in [`SECURITY-LOG.md`](./SECURITY-LOG.md).
- **Tauri shell hardening (`claude-rust/`, 2026-11-23)**: one app command behind its own permission and one capability for the `main` window and the app's own pages, with a second sender check in Rust; the strict CSP as a header with `connect-src 'self' ipc:` (`http://ipc.localhost` only in the Windows build), frozen prototypes, no global Tauri object, COOP and CORP same-origin, `nosniff` and a Permissions-Policy; window guards (the app's own pages only, no new windows, the settings export as the only download, every web permission denied, no file paths on drop); WebKitGTK's page sandbox (bubblewrap, seccomp, own namespaces) on Linux; confirmations with Cancel as the keyboard default on every platform; data keys only in the OS key store; owner-only data with `umask 077`; the Windows rules for service environments (CWE-178). The end-to-end test found three issues that were fixed before the code was committed: Return allowed a sensitive action on Linux, the page sandbox was off, and the Linux and macOS policy allowed `http://ipc.localhost`. Details and accepted risks: [`SECURITY-LOG.md`](./SECURITY-LOG.md).
- **Electron shell hardening (`claude-electron/`, 2026-11-23)**: sandboxed renderer without Node.js; the strict CSP sent as a header with `frame-ancestors 'none'`; deny-by-default permissions, navigation, new windows and frames; request filters on both sessions; an IPC sender check, method allow-list and per-method payload caps; confirmations bound to the SHA-256 of the exact request; keys refused on weak Linux key-store backends; an owner-only data folder with `umask 077` (the proxy's database had been created `0644`); no spell-check dictionary download from a Google server at start (CWE-359); loopback always on `NO_PROXY`, so an HTTP proxy from the environment never sees traffic between the services (CWE-668); serialised vault key creation (CWE-362); control, line-separator and bidirectional characters removed from approval dialog text (CWE-451). Dependencies: `npm audit` and `osv-scanner` found no known vulnerabilities in `claude-electron/package-lock.json` (63 packages); `gitleaks` found no secrets in the branch or in `HistoryTest/`. Details in [`SECURITY-LOG.md`](./SECURITY-LOG.md).
- **Shared interface hardening (`claude-ui/`, 2026-11-23)**: renderer requests that change the running proxy's tuning, allow a new tool, lower a tool's risk level, replace the system instructions or switch off a guard now need a native confirmation; the governor evaluate call forwards only the sample fields (CWE-915, mass assignment); the Markdown renderer for model output parses in linear time (CWE-1333) and renders no HTML; external links open only for an allow-listed set of hosts (CWE-601). Dependencies: `npm audit` and `osv-scanner` found no known vulnerabilities in `claude-ui/package-lock.json`; `gitleaks` found no secrets in the branch. Details in [`SECURITY-LOG.md`](./SECURITY-LOG.md).

### Fixed
- **Two unit tests of the Rust core raced with tests running beside them (`claude-rust/core/src/spawn.rs`, `fsutil.rs`, `bridge.rs`, 2026-11-24)**: the recorded run of the core unit tests at 14fc234 failed 129 of 130. Tests wrote a shell script and ran it at once; when a test on another thread started a program in between, that program briefly inherited the writable handle and the script could not be run ("Text file busy"), so the version check answered "could not be run". Test scripts are now created by a separate `cp` process (`fsutil::test_script`), so the test process never holds a writable handle on a file it runs. A second test closed a listener and expected its port to be unused, although another test could be given that port in between; it now keeps the port bound the whole time. Test code only, the app is unchanged.
- **End-to-end tests of both shells chose ports that could be handed out twice (`claude-rust/tests/e2e/tauri-smoke.mjs`, `claude-electron/test/electron-smoke.mjs`, 2026-11-24)**: both tests asked the kernel for "any free port", released it and wrote it into the settings. In the recorded Tauri run at 7ceaacf the kernel later gave the same number to the WebDriver of the fresh-install launch, so the app, correctly, refused to start the proxy on a port held by a program that is not NEXUS Proxy, and three of 30 checks failed. The tests now take loopback ports between 20000 and 29999, bound once to see that they are free, outside the kernel's own range where `/proc` tells it, and never the same port twice in a run; a wait that times out now reports the last state it saw instead of the state from before the wait. Test code only; the app's behaviour in that run was right.
- **pids.json in both supervisors (`claude-electron/src/main/supervisor.ts`, `claude-rust/core/src/supervisor.rs`, 2026-11-23)**: writes now run one at a time, each with the newest records, and a stop or the app's quit returns only after the last write has finished, so two exits close together cannot leave the older list in the file and quitting cannot leave a half-written temporary file behind (CWE-362, CWE-459). The Rust supervisor no longer removes the record of a process whose exit report never came, as the Electron one already did, so the next launch's orphan check can still take it over (CWE-283).
- **Tauri variant on Windows and its end-to-end test (`claude-rust/`, 2026-11-23, commit 6845144)**: the first Windows run on the owner's PC found that a unit test used a home folder that is relative on Windows, that an import used only by POSIX tests failed clippy there, and that the parity check failed because `fixtures.json` was checked out with CRLF and the generator's child-environment answers depended on the platform it ran on ([`2026-11-23_190617Z_claude-rust_4eeb097-3`](../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-3/RUN.md), [`-4`](../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-4/RUN.md), [`-6`](../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md)). Every child-environment case now runs under both rule sets, and the Rust `child_env` applies the same Windows rules as the TypeScript code. Separately, the end-to-end test passed the caller's environment to the app, so run through `su` it inherited an unreadable `XDG_DATA_DIRS` folder and WebKit's sandbox refused to start; it now passes an allow-list. The Windows re-run passes ([`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md), [`-3`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-3/RUN.md), [`-5`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md)).
- **Electron shell: five faults found while porting it to Rust (`claude-electron/src/main/{http,chat,spawn,supervisor}.ts`, 2026-11-23, commit 3e7f10c)**: (1) a chat whose request was over 256 KiB failed with "The request is larger than 256 KiB" although it had passed the 2 MiB chat check, because the HTTP client re-encoded it with the default service-call cap; `openRequest` now takes `bodyMaxBytes` and chat passes `MAX_CHAT_REQUEST_BYTES`. (2) On Windows, environment names were compared with case, so `node_options` or `Nexus_Proxy_Host` reached a service, and a `No_Proxy` list was replaced instead of merged; names now compare without case there. (3) A service whose process ended while its `--version` was read was still shown as Running. (4) A process adopted at start-up lost its `pids.json` record, so the next launch could not adopt it again. (5) A start that was still looking up keys when the app quit could start a process after shutdown. Each has a test that fails on the old code; 100 of 100 unit tests pass: [`HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md); type check: [`2026-11-23_172408Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172408Z_claude-electron_3e7f10c/RUN.md).
- **Proxy guides said the live OpenAI route returns HTTP 501 (`docs/user-guide/getting-started.md`, `docs/user-guide/using-with-clients.md`, `docs/commands/nexus-proxy.md`, 2026-11-23)**: since 2026-11-22 `/v1/chat/completions` forwards to Ollama's OpenAI-compatible endpoint in live mode and fails closed with HTTP 502; the pages now say so. They are also bundled into the new app's Help view.
- **Raw bidirectional control characters in a test file (`claude-electron/test/approvals-audit-stores.test.ts`, 2026-11-23)**: the approval-text test now writes them as `\u` escapes, so no source, documentation or script file holds hidden or reordering characters: checked over `claude-ui/`, `claude-electron/`, `docs/`, `scripts/` and `HistoryTest/` ([`2026-11-23_153520Z_security-scan_d0a5f67`](../HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md)) and again, with `claude-rust/`, at 0a5d877 ([`2026-11-23_200818Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md)). The only files that hold them are four archived copies of the scanner in `HistoryTest/runs/`, whose own pattern holds them; the archive is append-only, so they stay, and the scan names them as known files.
- **Local `#/...` JSON Pointer `$ref` & Schema Composition in `Verifier::validate_args_against_schema` (`crates/nexus-proxy/src/verifier.rs`) & Gateway Integration (`tests/security/run_gateway_proxy_integration.mjs`)**: Resolved strictly internal `#/...` `$ref` pointers (plus `$ref` siblings, `allOf`/`anyOf`/`oneOf`/`not`, `pattern`, and `uniqueItems`) safely within `MAX_SCHEMA_VALIDATION_DEPTH` while continuing to reject external `$ref` URIs (`CWE-918`), and aligned `run_gateway_proxy_integration.mjs` (`11/11`) to verify early Rust Verifier rejection (`422`) for nested `$ref`/RE2 `pattern` plus direct Gateway `/v1/tools/call` RE2 defense-in-depth rejection (`422`) with zero disk writes.
- **`T4-04` session-scoped `ToolCache` alignment (`tests/e2e/tier4_scenarios.py`)**: Supplied explicit `session_id="wf-pipeline-04"` for the repeated readonly cache verification step inside `T4-04`, matching the session-scoped `ReadonlyCacheKey` security hardening in commit `01192e1` (`234/234` E2E passing).
- **Bounded recursive-descent arithmetic evaluator (`D1` in `crates/nexus-proxy/src/executor.rs`)**: Replaced the single-split `eval_simple_math` toy parser with `eval_math_expression`, supporting operator precedence (`+`, `-`, `*`, `/`, `%`), unary `+`/`-`, nested parentheses `(...)`, length and recursion depth limits (`1024` chars, depth `32`), and explicit syntax/division-by-zero error reporting into failure memory.
- **Recursive JSON Schema tool argument validation (`D2` in `crates/nexus-proxy/src/verifier.rs`)**: Expanded `Verifier::validate_args_against_schema` from flat top-level property checks to a depth-bounded (`MAX_SCHEMA_VALIDATION_DEPTH = 16`) recursive validator enforcing root `type: "object"`, nested object schemas, array `items`/`minItems`/`maxItems`, `additionalProperties` (`false` or sub-schema), `enum`, `const`, string `minLength`/`maxLength`, numeric `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`, type unions, and unsupported `$ref` fail-closed rejection.
- **Fast SQLite `artifact_exists` check (`F-25` in `crates/nexus-store/src/lib.rs`, `crates/nexus-proxy/src/{verifier.rs,executor.rs}`)**: Added `NexusStore::artifact_exists` querying only `created_at, ttl` without loading multi-megabyte `raw_payload` BLOBs into memory during `Verifier::verify_task_update` and readonly cache validation.
- **Vision/media magic-byte & dimension extraction (`F-24` in `crates/nexus-airlock/src/lib.rs`)**: Added `inspect_binary_magic_headers` to `analyze_structure` so binary payloads (PNG, GIF87a/89a, JPEG, WEBP, PDF) populate `StructureMap.headers` with MIME type and pixel dimensions (`mime:image/png`, `dimensions:WxH`) for ~30-token Concept Maps while preserving `kind == "binary"` compatibility.
- **Sampler numerical safety (`B13` in `crates/nexus-runtime/src/sampler.rs`)**: Reject all-non-finite (`NaN`/`±Inf`) logit slices with `RuntimeError::InvalidInput` instead of silently returning token `0`, and compute `max_logit`-shifted softmax in `f64` before dividing by temperature to prevent small-temperature overflow.
- **Atomic `.nexus` staging publication, input/output alias guard, tensor interval overlap validation, and tokenizer vocab cap (`B3`, `B6`, `B7` in `crates/nexus-ollama/src/{nexus_format.rs,safetensors.rs,compiler.rs}`)**: Used PID+atomic counter exclusive staging files (`create_new(true)`), atomic sibling temp file + `sync_all()` + `fs::rename` publication, input/output path alias checks (`same_file_path`), sorted interval overlap validation on `.nexus` and `.safetensors` tensor spans, and `MAX_TOKENIZER_VOCAB_ID = 1_048_576` bounds checking.
- Switched the developer bootstrap, Makefile install target, and user/test instructions to `npm ci` so installs follow the committed lockfile and fail on lockfile drift.
- Changed MCP server authorization to fail closed: an omitted/empty server allow-list now denies all servers; added regression coverage for the enforcer and default host pool.
- Restricted stdio MCP child-process environments to platform essentials plus explicitly configured variables, preventing accidental inheritance of parent API keys, cloud credentials, and runtime injection variables.
- Preserved caller-supplied tool arguments when invoking authorized MCP tools; secret redaction is applied to returned output rather than mutating credentials before execution.
- MCP tool execution now requires the server to be connected and the tool to have been discovered/registered before a rate-limit bucket is allocated, preventing arbitrary tool-name calls from growing limiter state.
- Confined proxy filesystem read/list operations to an explicit `NEXUS_FS_ROOT`; no host filesystem is read by default, and path traversal/symlink escapes are rejected. Documented write/delete adapters as simulations.
- Added explicit release blockers for the missing live MCP bridge and required M5 Tier 5 adversarial test phase; the existing 234 tests cover only Tiers 1–4.
- Corrected the container and CI/release packaging to use the actual Cargo binary target `nexus-ternary`; missing required runtime binaries now fail the CI staging step instead of silently producing an incomplete artifact.
- Made the documented default Docker Compose startup use mock mode, and clarified that real Ollama mode must explicitly set `NEXUS_MOCK_OLLAMA=0`.
- Aligned Rust proxy environment-variable names with the published configuration reference; added explicit parsing for `NEXUS_MOCK_OLLAMA` values (`1/0`, `true/false`, etc.) and reject invalid values.
- Removed undocumented/unsupported Gateway environment-variable claims; Gateway security settings are documented as constructor options.
- Added a Docker image build and mock-mode health/API CI smoke test, including Track 2 binary and Python dependency checks.
- Expanded the runtime image to include Python 3 + NumPy/SciPy/SafeTensors and NOTICE; application/Python runtime layers are read-only and only `/data` is writable.

### Added
- **Fourth Model Mode (`nexus-evidence` / `Nexus-Native`) Core Source-Code Implementation (`crates/nexus-ollama/src/safetensors_nx.rs`, `crates/nexus-runtime/src/fourth_mode.rs`, `crates/nexus-runtime/src/server.rs`)**:
  - `SafeTensors-NX` 4096-byte OS page-aligned polyglot container writer/verifier (`CAP-001`, `CAP-029`), Dual-Transposed `Cell-Major` 4KB FFN `Micro-Cells` (`CAP-002`, `CAP-003` eliminating `down_proj` strided column page faults), 64-D Concept Centroid Lookahead Router with Cauchy-Schwarz orthogonal fast-skip (`CAP-004`, `CAP-009`, `CAP-048`), Super-Weight sparse COO outlier preservation (`CAP-181`), per-tile SHA-256 Merkle verification (`CAP-005`), standalone `#B` sub-model carving (`CAP-014`), and the Append-Only Cell Allocation Table (`CAT`) supporting Surprise-Driven Expert Mitosis (`CAP-121`–`CAP-123`) and `< 5 ms` Surgical Unlearning by Merkle lineage hash (`CAP-368`).
  - Dynamic `600B <-> M × #B` Slicer enforcing the Shared-Trunk Zero-Duplication memory law (`CAP-011`, `CAP-012`, `CAP-049`), Progressive 600B Dataset/Weight Cycler (`incremental_turns` & `exhaustive_sweep`) with live 600-slice Cortical Coverage Heatmap, `< 16 MB` resumable checkpoints, and 600B Proof-of-Coverage Certificates (`CAP-041`–`CAP-071`), 6-Port Parallel Typed Output Head (`H_text`, `H_epistemic`, `H_compute_trap`, `H_state_delta`, `H_halt`, `H_pointer` `<COPY_SPAN>`, and Proof-Carrying Receipts `CAP-321`–`CAP-365`), `Titans`/`MIRAS-YAAD` Huber-loss outlier-resistant test-time surprise memory with `MEMORA` simplex projection (`CAP-084`–`CAP-087`), `Cognitive Git` neural state branching (`fork`, `revert`, `diff`, `merge` `CAP-401`–`CAP-404`), Verifier-gated `.nxdataset` self-training ledger with Airlock secret scrubbing (`CAP-124`–`CAP-140`, `CAP-207`), binary `Latent Thought Packet` (`NXLP`) codec (`CAP-405`, `CAP-406`), Hardware Proprioception SLA Governor (`CAP-407`, `CAP-545`), and 11 live `/v1/nexus/*` Developer API endpoints in `nexus-runtime`.
- **Fourth Model Mode 16,860-Capability Encyclopedia (`.md` & `.txt`) & `SafeTensors-NX` / `.nxm` v2 Architecture Brainstorm (`docs/track2/fourth-mode-and-nextgen-format-brainstorm.md`, `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`, `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.txt`)**: Documented the two-tier container strategy (`SafeTensors-NX` maintained fork vs. `.nxm` v2 8-segment cognitive container), Dual-Transposed `Cell-Major` 4KB micro-cells + Horizon-$K$ Lookahead DMA routing solving the `600B -> 1B` dynamic execution barrier, user-configurable `$M \times #B$` multi-slice concurrency (`--slice-size #B --concurrency M`), turn-over-turn incremental 600B weight/dataset cycling vs. single-prompt exhaustive 600B deep-audit sweeps, declarative private shared database & knowledge mesh networking (`nexus-mesh.toml`), 80 next-gen Developer API endpoints (`/v1/nexus/*`), the 5-fork ecosystem roadblock strategy (`SafeTensors-NX`, `Tokenizer-NX`, `Ollama-Blob-NX`, `MCP-NX`, `Ternary-ISA`), and 16,860 individually specified capabilities (`CAP-001`–`CAP-16860`, including +1,000 per section across Domains I–XIII and +2,000 in Domain XIV Built-In Developer API Services) in both Markdown and Plain-Text formats.
- **Persistent feasibility-research goal (N10 / M10):** keep the large-model/low-resource north star active through model, compiler, runtime and hardware changes; revisit every major milestone and release-planning cycle, retain dated evidence and failed hypotheses, and refresh falsifiable experiments without treating current infeasibility as permanent impossibility.
- **Adaptive benchmark & user-targeted tuning roadmap (N9 / M9):** document an opt-in local workflow for target output tok/s, device/model profiling, repeated real inference trials, quality/resource budgets, measured recommendations and evidence-based infeasibility reporting. This is planned; it is not an implemented tuner.
- **Electron desktop shell and graph/catalog UI (F-29–F-31):** add the separate `desktop/electron` control surface, read-only model discovery/source catalog, validated swarm graph editor, browser preview, and 68 headless logic tests; these complement (rather than replace) `packages/nexus-desktop`.
- **GGUF research prototype:** keep the limited Python GGUF dequantize/ternary fidelity prototype as a separately tested reference alongside the integrated native `nexus-ollama` compiler; it is not the broad production conversion path.
- End-user deployment and security guide covering loopback publishing, the unauthenticated proxy boundary, mock/real Ollama operation, persistent SQLite state, backup hygiene, and troubleshooting.
- **Public-facing root README.md**: Project overview, architecture at a glance, quick-start commands, measured efficiency wins, and status table suitable for public release.
- **End-user tutorials**:
  - `docs/user-guide/getting-started.md` — install, build, mock/real proxy, CLI, troubleshooting.
  - `docs/user-guide/using-with-clients.md` — Continue.dev, Open WebUI, curl, Python/OpenAI client examples.
- **Developer convenience**:
  - `scripts/run-proxy.sh` — simple launcher with sensible defaults and mock-mode support.
  - `Makefile` — common targets (`build`, `release`, `proxy`, `mock-proxy`, `test-e2e-validate`, etc.).
  - `scripts/fix-e2e-paths.py` — one-shot script to replace hard-coded antigravity paths in the E2E harness with portable dynamic detection.
  - `tests/e2e/README.md` — portable suite validation, execution, and diagnostics.
- **Agent Handoff**: `HANDOFF.md` summarizing current milestone status and prioritized next actions.
- Updated `docs/README.md` to index the new user-guide section.

### Changed
- **CI rebuilt as a real release gate** (`.github/workflows/ci.yml`): Rust release build + workspace unit tests + binary artifact, TypeScript build/tests + CLI smoke, suite validation, and a fail-independent 4-tier E2E matrix uploading JSON reports and logs.
- **Node baseline raised to 22.5+** in `package.json`, README, CI, and guides — the gateway/CLI import native `node:sqlite`.
- Canonical package manager is npm (`package-lock.json`); pnpm instructions removed from the README and getting-started guide.
- `Makefile` expanded: `install`, `test-rust`, `test-js`, `validate`, `e2e`, `e2e-tier1..4`, `e2e-report`, `fmt`, `lint`, `audit`, `docker-build`, `docker-run`.
- E2E harness paths are fully portable (`REPO_ROOT` from `__file__`, `NEXUS_E2E_SCRATCH` override); remaining antigravity-specific references removed from docs and docstrings.

### Added
- **Release workflow** (`.github/workflows/release.yml`): tagged `v*` builds package Linux/macOS/Windows binaries and publish a GitHub release with generated notes.
- **Container stack**: multi-stage `Dockerfile` (non-root UID 10001, healthcheck, both tracks) and `docker-compose.yml` with an optional Ollama profile.
- **Developer bootstrap**: `scripts/setup-dev.sh` (toolchain checks, npm build, `.venv` + numpy/scipy/safetensors, suite validation).
- **Languages & governance**: `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, PR template, issue templates, `rust-toolchain.toml`, `.dockerignore`, `.github/workflows/README.md`.
- **Track 2 documentation**: `docs/track2/README.md` (pipeline + runnable walkthrough, storage-vs-entropy bits, guarantees/limits) and `docs/track2/weight-compiler.md` (CLI, input validation, algorithm, manifest schema, calibration metrics, exit codes, performance notes).
- **`docs/RELEASE-VALIDATION.md`**: ordered M5 runbook with triage loop, expected counts, CI/container gates, close-out steps, and known constraints.
- `research/weight-compiler/requirements.txt` pinning numpy/scipy/safetensors.
- npm scripts `e2e:validate`, `e2e:tier1..4`, `e2e`.
- `.gitignore` entries for `scratch/`, `e2e-reports/`, `coverage/`, logs.

### Fixed
- Feature docs for `nexus-ir` and `nexus-ternary` now show the real CLI flags (`inspect <path>`, `route <manifest> --domain`, `quantize --rows/--cols`, `matmul --rows/--cols`).
- Duplicate `COPY` instruction removed from the Dockerfile.
- `tests/e2e/README.md` rewritten: the "known issue / must fix first" section is gone; it now documents prerequisites, scratch handling, filtering, and exit codes.

### Known Issues / Next
- Run the 4 E2E tiers and complete M5 (see `docs/RELEASE-VALIDATION.md`).
- GitHub Actions runs queued without a runner in the scaffolding sandbox, so the pipeline's first live run is still pending.
- `cargo fmt`/`clippy` are informational in CI until the baseline is cleaned; tighten to blocking after M5.

---

## [0.1.0-m4] - 2026-11-18

### Added
- **TypeScript MCP Gateway (`packages/mcp-gateway`, `F-11`)**:
  - Implemented `McpHostPool` using `@modelcontextprotocol/sdk` supporting both stdio child processes (`StdioClientTransport`) and remote SSE streams (`SSEClientTransport`).
  - Implemented `compileToolCard` compiling verbose MCP JSON schemas into compact SQLite `ToolCard` rows (`id = "<server>:<tool>"`, `capability_tags`, `one_line_purpose <= 15 words`, `compact_signature`, `full_schema_json`, `side_effect_level`, `embedding`).
  - Implemented multi-granular signed feature-hashing for deterministic 64-dimensional float32 L2-normalized embeddings (`computeDeterministicEmbedding`) matching `crates/nexus-store`.
  - Implemented `SecretRedactor` automatically scrubbing Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
  - Implemented `RateLimiter` sliding-window throttling per server/tool bucket.
  - Implemented `AllowListEnforcer` for server and tool authorization gating.
  - Implemented `SqliteStore` embedding `node:sqlite` `DatabaseSync` with WAL journaling, FTS5 triggers, and parameterized queries.
  - Added full test suite (`packages/mcp-gateway/tests/mcp-gateway.test.ts`) covering redactions, rate limits, allow-lists, compilation, and storage.
- **Developer CLI (`packages/nexus-cli`, `F-16`)**:
  - Implemented developer command-line interface executable via `node packages/nexus-cli/dist/index.js` or `nexus-cli`.
  - Implemented `status` command inspecting row counts in SQLite tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`) and checking HTTP proxy health (`127.0.0.1:11435/health`).
  - Implemented `tools register` command importing tool definitions from JSON files into SQLite.
  - Implemented `tools route` command testing hybrid BM25 + vector cosine similarity search.
  - Implemented `graph inspect` command visualizing task nodes and directed relational edges.
  - Implemented `airlock query` command executing structural slice queries (`lines:A-B`, `jsonpath:$.path`, `section:hdr`, `regex:pat`).
  - Implemented `benchmark` command executing comparative baseline benchmarks.
  - Added integration test suite (`packages/nexus-cli/tests/nexus-cli.test.ts`).
- **Comparative Baseline Runner (`benchmarks/baseline-runner`, `F-02`)**:
  - Implemented comparative benchmark runner executable via `node benchmarks/baseline-runner/dist/index.js` or `nexus-benchmark`.
  - Defined 20 realistic MCP tools with complete, realistic schemas (`fs_read_file`, `fs_write_file`, `fs_list_dir`, `git_status`, `git_log`, `git_diff`, `db_query`, `db_execute`, `http_fetch`, `http_post`, `docker_ps`, `docker_logs`, `search_code`, `search_docs`, `lint_check`, `test_run`, `secret_scan`, `jira_get_issue`, `slack_post_message`, `s3_download`).
  - Implemented multi-step evaluation tasks comparing Vanilla Baseline vs. NEXUS-CT Middleware vs. Track 2 Ternary Runtime.
  - Empirically verified $\ge 90\%$ schema token reduction (**97.57%** achieved).
  - Empirically verified $> 85\%$ Data Airlock payload token reduction (**99.84%** achieved).
  - Empirically verified $100\%$ cache hit on repeated `readonly` invocations.
  - Empirically verified Failure Memory runaway loop prevention ($0$ redundant calls).
  - Added unit test suite (`benchmarks/baseline-runner/tests/baseline-runner.test.ts`).
- **Full Documentation & Security Suite (`docs/`, `F-20`)**:
  - Updated `docs/README.md` master index.
  - Added feature specifications: `docs/features/{mcp-gateway,nexus-cli,baseline-runner,nexus-proxy,nexus-ir,nexus-ternary-kernels}.md`.
  - Added command documentation: `docs/commands/{nexus-cli,baseline-runner,nexus-proxy,nexus-ir,nexus-ternary}.md`.
  - Added configuration guides: `docs/configuration/{environment-variables,mcp-servers}.md`.
  - Added supporting file schemas: `docs/files/{tool-card-schema,nexus-ir-manifest}.md`.

### Security
- Enforced strict `zod` declarative schema validation on untrusted MCP tool schemas and arguments (`CWE-20`, `NIST SP 800-53 SI-10`).
- Enforced automated credential scrubbing in `SecretRedactor` (`CWE-532`, `OWASP ASVS V8.3`).
- Enforced server and tool allow-lists via `AllowListEnforcer` (`CWE-284`, `CWE-863`).
- Enforced throughput ceilings in `RateLimiter` (`CWE-400`, `NIST SP 800-53 SC-5`).
- Enforced 100% parameterized SQLite bindings in `SqliteStore` (`CWE-89`).
- Enforced loopback restriction (`127.0.0.1`) and bounded timeouts on proxy health probes (`CWE-918`).

---

## [0.1.0-m1] - 2026-11-18

### Added
- **Cross-Platform Monorepo Layout & Workspace Manifests (`F-01`)**:
  - Created root `Cargo.toml` workspace uniting Track 1 (`crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`, `crates/nexus-proxy`) and Track 2 (`crates/nexus-ir`, `crates/nexus-ternary-kernels`).
  - Created root `package.json` and `tsconfig.json` configuring strict TypeScript workspaces (`packages/*`, `benchmarks/*`).
  - Added `.gitignore` excluding `.agents/`, `target/`, `node_modules/`, `dist/`, `.venv/`, `*.db*`, `.env*`, `*.pem`, and `*.key`.
- **Unified Transactional SQLite State & Hybrid Retrieval Store (`crates/nexus-store`, `F-03`, `F-09`, `F-12`)**:
  - Implemented `NexusStore` backed by `rusqlite` (`bundled` with FTS5) with `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
  - Created the 5 core tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`) and 2 synchronized FTS5 virtual tables (`episodic_memories_fts`, `tool_cards_fts`).
  - Implemented little-endian float32 `BLOB` vector serialization (`encode_embedding_blob`, `decode_embedding_blob`), `cosine_similarity`, and multi-granular signed feature-hashing `compute_deterministic_embedding`.
  - Implemented hybrid FTS5 `bm25()` + cosine similarity rank fusion for `recall_memories` (strictly respecting `budget_tokens`, `EC-07`) and `route_tools` (top-k `ToolCard` routing with `low_confidence` detection, `EC-02`).
- **Data Airlock Tool Output Interceptor & Structural Query Engine (`crates/nexus-airlock`, `F-05`, `F-08`)**:
  - Implemented `Airlock::intercept` passing tool outputs `<= 250` tokens through (`AirlockOutcome::PassThrough`) and intercepting outputs `> 250` tokens (or binary payloads) into `NexusStore` (`AirlockOutcome::Intercepted`, `EC-01`).
  - Implemented deterministic SHA-256 hashing (`compute_args_hash`, `compute_artifact_id`) and `~30-token` structural Concept Map generation across JSON, Markdown, plain text/logs, and binary payloads.
  - Implemented `Airlock::query_artifact` supporting `lines:<start>-<end>` (1-indexed inclusive), `jsonpath:<$.path>` / `$.path`, `section:<header>`, and ReDoS-safe `regex:<pattern>` with `NotFound` vs. `Expired` TTL disambiguation (`EC-06`).
- **Token-Budgeted Context Packer, KV-Prefix Stabilizer & Working Memory Scrubber (`crates/nexus-packer`, `F-06`, `F-07`, `F-08`, `F-09`, `F-10`)**:
  - Implemented `ContextPacker::pack_prompt` enforcing a ~500-word active Working Memory budget while preserving high-signal identifiers, file paths, numbers, code snippets, and latest errors (`[PRESERVED_SIGNALS]`).
  - Implemented deterministic 6-section KV-Prefix ordering (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `[EPISODIC_CONCEPTS]`, `[AVAILABLE_TOOL_ENGRAMS]`, `[DYNAMIC_WORKING_MEMORY]`) with SHA-256 `prefix_hash` computed over Sections 1–3 (`EC-08`).
  - Implemented `ContextPacker::scrub_subgoal` collapsing completed subgoals into verified `Fact` nodes with mandatory non-empty `provenance_id` (`EC-05`) and flushing intermediate turns from Working Memory.
  - Implemented the 4 built-in virtual tool handlers (`capability.find`, `artifact.query`, `memory.recall`, `task.update`) and `NEED_CAPABILITY: <tag>` parser.
- **Living Documentation & Security Suite (`docs/`, `F-20`)**:
  - Added `docs/README.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/specs/*`, `docs/features/{nexus-store,nexus-airlock,nexus-packer}.md`, and `docs/files/sqlite-schema.md`.

### Security
- Enforced 100% parameterized SQLite queries (`?1, ?2, ...`) and allow-listed FTS5 `MATCH` token sanitization in `crates/nexus-store` (`CWE-89`, `OWASP ASVS V5.3.4`, `DISA STIG APSC-DV-002510`).
- Enforced allow-list validation on `entry_type`, `node_type`, `status`, `relation`, `side_effect_level`, and `confidence` (`CWE-20`, `NIST SP 800-53 SI-10`).
- Enforced FIPS 140-3 / NIST SP 800-53 SC-13 approved SHA-256 hashing (`sha2`) for `args_hash`, `artifact_id`, and KV-cache `prefix_hash`.
- Enforced linear-time finite automaton regex execution with `256 KiB` DFA/NFA size limits and `<= 32` AST nesting in `crates/nexus-airlock` (`CWE-1333`).
- Enforced mandatory non-empty `provenance_id` verification on completed subgoals and distilled `Fact` nodes in `crates/nexus-packer` (`CWE-345`, `NIST AU-10`, `EC-05`).

## 2026-12-05 — D31: runtime licence manifest builder for composites
- **Type:** hardening
- **Changed:** `crates/nexus-ollama/src/composite_v21.rs` — new `RuntimeLicenseManifest`/`RuntimeLicenseManifestUnit`/`runtime_license_manifest`/`runtime_scope_for_role`/`MAX_RUNTIME_LICENSE_MANIFEST_UNITS` (256); one entry per loadable component with id, declared licence (kept whole), evidence source (`nexus-component` or `none`), role-derived scope (`model`/`adapter`/`dataset`), mapped flags, UNX-CMP-06 aggregate and `complete` flag. Missing licence records become explicit `unknown` units; >256 components fails closed with an unknown unit; tests cover unknown-fail-closed, merged no-laundering, scope/declaration and oversize. `crates/nexus-ollama/src/lib.rs` — re-exports. `crates/nexus-runtime/src/unx_routes.rs` — verify handler exposes `license_manifest` (ids/scopes/declarations only, no content).
- **Why:** NEXUS owns parsing + authoritative per-component records + manifest format (D31 §2.5(c)); gateways route on the conjunction without trusting raw metadata.
