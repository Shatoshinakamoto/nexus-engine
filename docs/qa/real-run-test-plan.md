# Real-run test and validation plan (engine, tooling, desktop)

*Plan written 2026-11-28. Status of every item below: **planned, not executed**. Nothing here is a claim that a
feature works; results live only in `HistoryTest/runs/` and a row is checked off only as described in section 9.*

## 1. Why this plan exists

On 2026-11-28 the first `cargo test --workspace` on main showed that 191 roadmap rows had been marked done
(161 Met, 30 Met-partial) while `nexus-runtime` did not compile. PR #246 fixed the build and several real bugs
(inverted seccomp jumps, a dropped respawned child, a Hub route that ignored its transport); the suite now passes
(954 passed, 0 failed, 14 skipped, run `HistoryTest/runs/2026-11-28_121624Z_workspace_8a63875`). Of 17,718 source
checklist entries only 3 are independently verified
([totals](../roadmap/MASTER-ROADMAP-TOTALS.txt), [review](../roadmap/MASTER-ROADMAP-INITIAL-REVIEW.txt)).

Passing unit tests mostly prove that code agrees with its own fixtures. This plan adds what has been missing:
**real small public models, real files, real processes, real windows**, and a test for every feature including the
ones labelled experimental, which are treated as production features from now on.

## 2. Principles

1. **Real over mocked.** A test counts as a real run only if it loads a real checkpoint (or a real file of the format
   under test), starts the real binary or app, and checks an output that a mock could not produce (generated text
   that matches a reference, a re-loaded file that is byte- or tolerance-equal, a window that shows the result).
   Synthetic fixtures stay as fast regression tests but are labelled `synthetic` in the run record.
2. **Experimental = production.** Every feature listed in `docs/features/*`, `docs/ROADMAP_STATUS.md`, the Fourth
   Mode catalog and the desktop views gets the same four checks: it runs, it fails closed on bad input, it is
   documented as built, and it is reachable from the UI/CLI it claims. An experimental flag is not a reason to skip.
3. **Safeguards must protect and must not obstruct.** Every safeguard (approvals, consent gates, airlock, offline
   mode, sandbox, CSP, limits, Fourth Mode profiles) gets a pair of tests: a *deny* test (the dangerous request is
   refused with a clear reason) and an *allow* test (the same legitimate workflow, done the normal documented way,
   succeeds without the user having to disable anything). A safeguard that blocks a legitimate workflow is a bug
   (severity equal to the bug it prevents), not a "working as designed".
4. **Honest evidence.** Each run goes through `scripts/history_test.py` (`run` in the cloud, `add --machine pc` for
   the PC) and is linked from the page that reports it. Failed, flaky and invalid runs are kept. Tests are never
   skipped, loosened or quarantined to get green; a known gap becomes a row in the bug ledger (section 8).
5. **Find, then fix.** Each workstream both tests and debugs its own area: a failing real run leads to a minimal
   regression test (synthetic, in the crate), the fix, and a re-run of the original real run, in one small PR.
6. **Licence and size hygiene.** Models are downloaded at run time into a scratch folder outside the repo, pinned by
   repo id, revision and SHA-256, and never committed (HistoryTest records name, revision and digest only). Check
   each model's licence on the day of the run and record it; skip, and say so, any model whose licence forbids the
   use.

## 3. Test levels and naming

| Level | Meaning | Where it runs |
|---|---|---|
| L0 | Existing fast suites (cargo, tsx, pytest, node --test, docs checks) | cloud, every PR |
| L1 | Real-file: real small checkpoint or real file, one crate or one CLI command | cloud |
| L2 | Real-runtime: the real server/proxy/gateway process, HTTP and CLI against it, real model loaded | cloud (CPU) and PC |
| L3 | Real-desktop: the packaged or dev Tauri app driven through its window (Xvfb on Linux, real desktop on PC) | cloud (Linux) and PC (Windows) |
| L4 | Soak/fault: long runs, fault injection, resource limits, crash and restart | cloud now or tonight, PC |

Test ids are `RR-<workstream>-<nnn>` (for example `RR-W3-012`), listed in each workstream's own results page
`docs/qa/real-run/<workstream>.md`. A test id is stable; the run folder that last executed it is linked beside it.

## 4. Model and data matrix (pin and record at run time)

Candidates, all small enough for the cloud CPU. Verify the id, revision, size and licence on the day; replace any
that moved. The roster is the starting point, not a promise.

| Role | Candidate | Used for |
|---|---|---|
| Tiny text LM (GGUF) | `ggml-org/tinyllamas` stories260K / stories15M | fastest end-to-end generation, deterministic seed checks |
| Small chat LM | `HuggingFaceTB/SmolLM2-135M-Instruct` (and 360M), `Qwen/Qwen2.5-0.5B-Instruct` | chat, tool calling, structured output, templates, merge pairs (same base, two fine-tunes or two sizes of one family) |
| Same weights, other formats | the same SmolLM2 as safetensors, GGUF (F16, Q8_0, Q4_K_M), and via Ollama store when Ollama is available | conversion round-trips and format detection |
| Embedding / rerank | `sentence-transformers/all-MiniLM-L6-v2`, a small BGE reranker | embed and rerank routes |
| Speech | `openai/whisper-tiny` (STT), a small TTS if licence allows | speech routes, voice cascade |
| Vision / image | a tiny CLIP or ViT; `hf-internal-testing` tiny diffusion pipelines | vision routes, image and video production backends, image ecosystem detection |
| Adapters | a small public LoRA for SmolLM2 or Qwen2.5-0.5B | adapter lifecycle, merge of LoRA into base |
| Ternary | BitNet b1.58 small checkpoint (e.g. 2B-4T if it fits; otherwise a self-quantized tiny model through `nexus-ternary-kernels`) | ternary kernels and TQ1_0/TQ2_0 bridge |
| Hostile / broken | `fuzz/corpus`, `tests/fixtures`, truncated and bit-flipped copies of the real files above, a pickle `.bin`, zip bombs, tar traversal | detection, sandboxed conversion, loaders |
| MCP | `tests/support/mcp-echo-server.mjs`, the filesystem and fetch reference MCP servers, `scripts/media-mcp-server.mjs` | gateway and tool path |

Network use is limited to the Hub and package registries. If the proxy blocks a host, read `/root/.ccr/README.md`;
never disable TLS verification. The Hub answered from the cloud container on 2026-11-28.

## 5. Area test matrix

Each row is a test family; the workstream owner expands it into `RR-` ids. "Safeguard pair" means the allow/deny
test from principle 3.

### 5.1 Runtime (`crates/nexus-runtime`, `nexus-ternary-kernels`)

- Load real GGUF and safetensors checkpoints; tokenizer round-trip against the reference tokenizer; first-token and
  N-token greedy output equal to a pinned reference (llama.cpp or `transformers` run once, output stored as fixture).
- Sampler (temperature, top-k/p, min-p, repetition penalty, seed determinism), stop sequences, max tokens, streaming
  (SSE and NDJSON), cancellation, client disconnect, concurrent requests, batching, paged attention and paged KV,
  speculative decoding (must equal non-speculative output at temperature 0), sharding and tensor shards, memory
  arbiter under a low `ulimit`, GPU paths (skipped with a recorded reason on CPU-only hosts; run on the PC if a GPU
  exists).
- Routes: every route in `docs/features/nexus-runtime.md` and the coverage matrix (228 routes, 13 CLI commands) is hit
  once with a valid and an invalid body; responses checked against the documented schema.
- Chat templates and dialects, tool calls and structured output (JSON schema), embeddings, rerank, vision, speech,
  realtime, voice cascade, documents, cogentic.
- Fault: kill the child mid-generation, supervisor respawn keeps the new child, out-of-memory, disk full on the store,
  corrupted model file mid-load, port in use.

### 5.2 Formats, detection, conversion (`nexus-ollama`, `nexus-detect`, `nexus-ir`, `nexus-store`, `nexus-packer`)

- Detection and tagging on the real model matrix and on a folder scan: format, architecture, quant, licence flags,
  capability tags, Ollama store, image stores (ComfyUI, A1111, Optuna-style folders), DDUF, ONNX, zip/tar; unknown
  architecture reported as unknown, never as llama (`UNX-GAP-17`).
- Tagger accuracy on the pinned corpus against the published expectation (`UNX-QA-02`).
- Hub lookup live (opt-in HTTPS transport), cache, consent and allow-list paths.
- Conversion round trips with equality or stated tolerance: safetensors -> GGUF -> safetensors, GGUF -> `.nxm` ->
  GGUF, `.nxm` v2 -> v2.1, composite container pack/unpack, TQ1_0/TQ2_0 bridge against upstream vectors, quantization
  F16 -> Q8_0 -> Q4_K_M with perplexity or logit-distance bound on a fixed text. Each converted file must also be
  *loaded and run* by the runtime (a file that converts but does not load is a failure).
- Integrity: tampered segment, wrong digest, non-zero encryption mask on v2 (warn) and 2.1 (refuse), truncated file,
  hostile headers, pickle refused with sandboxed conversion offered, sandbox escape attempts (Linux seccomp and
  namespaces), fuzz targets run for a fixed budget with the corpus.

### 5.3 Merge, fuse, compose, train (`merge_backend`, `quant_convert_backend`, `fidelity_gate`, `connector_training`, `structured_ffn`, `conversion_lineage`, `research/`)

- Linear/SLERP/TIES/DARE style merges of two real same-family models: merged file loads, generates coherent text,
  weight arithmetic checked on sampled tensors against a NumPy reference, lineage and modification records written,
  licence aggregation (most restrictive wins), refusal when architectures or tokenizers disagree.
- LoRA merge into base equals base + adapter applied at runtime within tolerance.
- Fuse/compose across formats and modalities (composite `.nxm` with text + embedding, adapter + base), selective
  loading of one component, partial load memory below full load.
- Fidelity gate and QA eval gate: a deliberately corrupted merge must fail the gate; a good merge must pass.
- Reproducibility (`UNX-QA-05`, `UNX-QA-11`): repeat a merge, a quantization and a short training recipe twice with
  fixed seeds; record bitwise equality or the explained difference.
- Connector training and dataset intake/ledger: tiny dataset, a few steps on CPU, loss decreases, ledger export,
  consent gate on voice/face datasets (deny without consent, allow with a valid record, revocation quarantines).

### 5.4 Middleware, MCP, CLI, gateway (`nexus-proxy`, `nexus-airlock`, `packages/mcp-gateway`, `packages/nexus-cli`, `benchmarks/baseline-runner`, `tests/e2e`)

- Proxy in front of a real runtime (and Ollama when present): `/api/chat`, `/v1/chat/completions`, embeddings, tags,
  streaming, airlock ingest at the 250/251 token boundary, artifact query, task graph, episodic memory, tool cards,
  failure memory, workflows (pause on destructive tool), session roots, ledger, cache, offline mode.
- Gateway with the reference MCP servers: tool discovery, allow-list (the gateway refuses to start with nothing
  allowed), calls, error mapping, output size limits, secret redaction, prompt-injection-style tool output that must
  not escape the airlock.
- CLI: every command and flag in `docs/commands/nexus-cli.md`, `nexus-proxy.md`, `nexus-ir.md`, `nexus-ternary.md`,
  exit codes and JSON output.
- The existing 4-tier Python E2E suite (`tests/e2e`, `make e2e`) executed on a release build, plus the
  `live-model-validation` script and baseline benchmarks with a real model; compare numbers with `benchmark-http` and
  `benchmark-native`, record hardware.
- P2P profile: non-loopback `--host` refused without `--profile p2p-ai`; `.p2pjoin` parsing; advert/probe
  verification against known-answer vectors.

### 5.5 Production, Fourth Mode, safeguards (`production*`, `media*`, `speech*`, `image*`, `video*`, `fourth_mode*`, `tool_review`)

- Production jobs for text, speech, image, video and audio with the small models above: job lifecycle, limits,
  cancellation, produced-component records, metadata hygiene, `sensitive:` tags.
- Consent (`UNX-SR-22`, `UNX-SEC-18`): deny without a record, allow with one, wrong scope refused, revocation
  quarantines outputs. Media safeguards: allow ordinary content, refuse the listed classes.
- Fourth Mode: every safeguard profile (including the authorised pentest lab profile) toggled on and off; the
  non-disableable core invariants cannot be turned off through any route or UI path; `nxguard_` receipts verify.
  The 16,860-entry CAP catalog is **sampled by risk tier and domain** (all CAP-361..CAP-400 safeguards, all
  entries in security-sensitive domains, plus a seeded random 2 percent of the rest) and each sampled entry is
  traced to code and to an executed test or recorded as unimplemented. Receipts that are generated by a shared
  domain check do not count as execution of the specific capability.

### 5.6 Desktop (`claude-ui`, `claude-rust/core`, `claude-rust/src-tauri`)

- Existing suites: `npm test` in `claude-ui`, `check:i18n`, `contrast`, `ui-smoke`, `cargo test` in `claude-rust`
  (needs `claude-ui/dist` built first), parity fixtures, script tests.
- Real-desktop (L3), one scripted scenario per view (Home, Setup, Chat, Models, Model Workshop, Runtime, Router,
  Workflows, Swarm, Tools, Memory, Activity, Api, Connections, FourthMode, Research, Help, Settings) driven through
  the real window (Playwright against the dev server for logic, then the Tauri window on Xvfb and on the PC):
  first-run setup and import, start/stop services, load a real model and chat with streaming, switch models,
  convert a model, merge two models from the Model Workshop, run a workflow, call an MCP tool, use airlock, memory
  recall, offline mode, update check against a throwaway feed, keyboard navigation, screen reader labels, light/dark,
  window close/minimise/restore, restart with state preserved, crash and relaunch.
- **Safeguard-friction suite** (principle 3): every sensitive action that raises an approval dialog (tool execution,
  file write, config change, connection add, service start, update install) is run as a normal user would. Check:
  exactly one native dialog; default is Cancel; Approve completes the action; Decline leaves state unchanged; a
  burst of 6 requests does not wedge the queue; the 120 s expiry works; approvals are audited; Offline Mode refuses
  only network-dependent actions and says why; CSP does not block bundled assets, fonts, workers or the local
  gateway; the loopback-only host rule does not block `127.0.0.1`, `localhost` or `[::1]`; limits never truncate a
  legitimate long chat. Each friction found is a bug report with the exact click path.
- Packaging: build installers (Linux deb/AppImage in the cloud if the toolchain allows; NSIS and MSI on the PC),
  install, launch, upgrade over the previous build, uninstall, settings import from the preview ids. Signing is out of
  scope (SignPath and decision D10 are parked).

### 5.7 Windows-only and hardware-only (PC `SatoshiNakamoto`, see project memory `long-runs`)

- Windows builds of `claude-rust` and the engine; WebView2 behaviour; installer and uninstall; Windows path and CRLF
  handling in the loader and CLI (git `core.autocrlf=true` on the PC); `UNX-RUN-03` Windows layer; the `UNX-RUN-21`
  isolation spike; Windows half of `UNX-SEC-03` and `UNX-QA-08` escape and per-phase runs; GPU backends if a GPU is
  present; real-model L2 runs repeated on Windows for the smallest two models; real-desktop L3 on the real desktop
  without taking over the owner's screen unasked.
- PC rules: use a detached worktree of the commit under test, no commits or pushes, no installs, send logs as text
  with the profile folder written as `%USERPROFILE%`.

### 5.8 Cross-cutting

- Security: `cargo audit`, `npm audit`, `osv-scanner`/`trivy` where installable, gitleaks (not installed in the cloud;
  PC lacks it too, install into the scratch folder from a pinned release), Semgrep, the hostile corpus, fuzz budget.
- Docs honesty: `docs-tests`, `master-roadmap-check`, `unx-plan-check`, `coverage-audit --check`, every documented
  command and flag actually accepted by the binary (extract from docs, run `--help`/dry run).
- Performance budgets from `registry/unx-perf-budgets.json` measured on real models, with hardware recorded.

## 6. Workstreams (parallel threads)

Eight workstreams, each one thread and one branch/PR line. "Touches" lists the files the workstream owns; two
workstreams never edit the same file. Shared files are handled by the rules in section 7.

| # | Title | Needs PC | Depends on |
|---|---|---|---|
| W1 | Runtime real-model runs | optional (GPU part) | none (starts first; publishes the model download helper) |
| W2 | Formats, detection and conversion round trips | no | soft: W1 model helper |
| W3 | Merge, fuse, quantize, train | no | soft: W2 converters for cross-format cases |
| W4 | Proxy, gateway, CLI and E2E suites | optional (Ollama run) | soft: W1 model helper |
| W5 | Production, Fourth Mode and safeguards | no | soft: W1 model helper |
| W6 | Desktop real-desktop and safeguard friction (Linux) | no | W4 gateway behaviour for chat cases |
| W7 | Windows and hardware validation | **yes** | W1-W6 scenarios (starts with the build and install checks, which need nothing) |
| W8 | Roadmap row verification and evidence ledger | no | continuous; final pass after W1-W7 |

Scope, touched files, PC need and ordering per workstream:

- **W1 Runtime real-model runs.** Scope 5.1. Touches: `crates/nexus-runtime/src/{engine,decode_loop,sampler,tokenizer,stream,server,batch,paged_*,speculative,sharding,tensor_shards,shard_buffer,memory_arbiter,gpu_*,hardware,supervisor,jobs,realtime,vision,speech*,embed_rerank,tool_calls,dialects,generation_*}.rs`, `crates/nexus-ternary-kernels/**`, `tests/real/runtime/**`, `scripts/real/fetch_models.py` (owner of the model helper), `docs/qa/real-run/w1-runtime.md`.
- **W2 Formats and conversion.** Scope 5.2. Touches: `crates/nexus-ollama/**`, `crates/nexus-detect/**`, `crates/nexus-ir/**`, `crates/nexus-store/**`, `crates/nexus-packer/**`, `fuzz/**`, `registry/**`, `tests/fixtures/**`, `crates/nexus-runtime/src/{sandboxed_converter,isolation,hub_lookup,unx_routes,tags,metadata_hygiene}.rs`, `docs/qa/real-run/w2-formats.md`.
- **W3 Merge, fuse, quantize, train.** Scope 5.3. Touches: `crates/nexus-runtime/src/{merge_backend,quant_convert_backend,fidelity_gate,qa_eval_gate,connector_training,structured_ffn,conversion_lineage,modification_record,dataset_*,adapter*,produced_component}.rs`, `research/**`, `scripts/{qa05,qa11,unx-qa02}*.py`, `tests/real/merge/**`, `docs/qa/real-run/w3-merge.md`.
- **W4 Proxy, gateway, CLI, E2E.** Scope 5.4. Touches: `crates/nexus-proxy/**`, `crates/nexus-airlock/**`, `crates/nexus-p2p-profile/**`, `packages/**`, `benchmarks/**`, `tests/e2e/**`, `tests/test_*.py`, `scripts/{live-model-validation,benchmark-*,conformance-suite,p2p-runtime-parity-gate}.py`, `docs/qa/real-run/w4-middleware.md`.
- **W5 Production, Fourth Mode, safeguards.** Scope 5.5. Touches: `crates/nexus-runtime/src/{production*,media_safeguards,image_*,video_*,speech_*,av,fourth_mode*,tool_review,security_events,task_contract,capability_*,cogentic,handoff,remote_records}.rs`, `docs/track2/**` only for catalog sampling notes, `tests/real/production/**`, `docs/qa/real-run/w5-production.md`.
- **W6 Desktop real-desktop and friction.** Scope 5.6. Touches: `claude-ui/**`, `claude-rust/**` (except `claude-rust/scripts/signing*`), `tests/real/desktop/**`, `docs/qa/real-run/w6-desktop.md`.
- **W7 Windows and hardware.** Scope 5.7. Touches: new files only (`scripts/win/**`, `docs/qa/real-run/w7-windows.md`, `HistoryTest/runs/*` via `add`); it reports bugs to the owning workstream instead of fixing outside its files.
- **W8 Roadmap verification and ledger.** Scope: review the 191 UNX rows against executed evidence, `UNX-DOC-04` registration, reconcile contradictory dated documents, maintain the bug ledger and the totals. Touches: `docs/roadmap/**`, `scripts/master-roadmap-*.py`, `docs/ROADMAP_STATUS.md`, `docs/COVERAGE.md`, `docs/qa/real-run/README.md` and `bug-ledger.md`, `tests/test_master_roadmap_inventory.py`.

## 7. Working rules that keep parallel threads from colliding

1. One branch per workstream, from fresh main (`claude/<thread>`), one PR at a time per workstream; bug fixes go in
   their own small PRs from main so a failing fix never blocks the evidence PR.
2. A workstream edits only files in its "Touches" list. A bug in another workstream's file is reported to the
   coordinator with the failing run and a proposed minimal test; the coordinator routes it. Exception: a one-line
   build break that stops everyone may be fixed in place and reported.
3. Shared files (`docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/README.md`, `docs/roadmap/MASTER-UNIFIED-ROADMAP.md`,
   `HistoryTest/INDEX.csv`, `HistoryTest/README.md`) are edited last, in a tiny commit, after rebasing on main.
   `INDEX.csv` and the README table are regenerated with `python3 scripts/history_test.py index`, never merged by hand.
4. Cargo and npm builds share nothing between cloud threads, but the PC has one working copy: only W7 uses it, and one
   RC session at a time.
5. Load balance: at most four threads run builds at once in the cloud; others do reading, test writing and docs.
   Pause a thread (end its turn with a reminder) if two threads hit the same file twice, or when a usage-limit
   warning appears (see memory `workflow-usage-limit`: commit and push first, batch lookups, restart once).
6. Every workstream ends with: its results page, linked `HistoryTest` runs, a bug ledger entry per failure (fixed,
   open with severity, or accepted risk with reason), and a list of rows it believes can be checked off for W8 to
   review (workstreams never edit `REVIEWED_ROWS` themselves).

## 8. Bug ledger

`docs/qa/real-run/bug-ledger.md` (created by W8) holds one entry per defect: id `RRB-nnn`, area, found by test id,
run folder, severity (blocker/high/medium/low), status, fixing PR, and the regression test. A friction caused by a
safeguard uses the area `safeguard-friction`.

## 9. Check-off rule (status spec)

From the master roadmap review (see the "HOW TO UPDATE" section there): a row is marked independently verified only
when its **whole** acceptance text has been executed on real code and the run is archived. In practice:

- `REVIEWED_ROWS` in `scripts/master-roadmap-inventory.py` maps a row id to the sha256 of the exact row line, so any
  edit to the row drops its mark. Only W8 adds rows, after reading the row, the code, the run record and the logs.
- A passing synthetic test, a static/mirror verifier (`scripts/verify-*-requirements.py`) or a generated receipt is
  evidence for a later review, never a check-off by itself.
- Partial, blocked or owner-dependent rows stay unchecked with the reason. Totals files are regenerated with
  `python3 -I scripts/master-roadmap-inventory.py` and compared with `--check`.
- The Fourth Mode catalog, UIP rows and legacy lists are not summed into the UNX count without a deduplication
  crosswalk.

## 10. Order of work and exit criteria

1. Day 0: W1 publishes `scripts/real/fetch_models.py` (pinned ids, revisions, digests, licence check) and the shared
   run recipe; W6 and W7 begin with builds and existing suites, which need no models.
2. W1-W6 run in parallel; W7 starts with the PC build/install checks and picks up scenarios as they stabilise.
3. W8 reviews continuously and does the final pass.
4. Exit: every route, CLI command, desktop view and registered feature has at least one executed real run or a
   ledger entry saying why not; zero open blocker or high bugs; all friction bugs fixed or accepted by the owner;
   totals regenerated; the section 5 families each have a linked `HistoryTest` run. Anything that cannot be run
   (no GPU, no owner credentials) is listed as not run, never as passed.

## 11. Out of scope

Code signing and the update-feed key, SignPath, and decision `UNX-D10` are parked by the owner; no test waits on them.
The deprecated `desktop/` and `packages/nexus-desktop` folders are not tested beyond `make desktop-deprecated-test`.

## 12. Test evidence

None yet. This page is a plan; the first runs will be linked here and on each workstream page.
