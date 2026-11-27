# NEXUS Engine — Live Build, Debug, Verification & UI Goals

*Maintained autonomously alongside [MASTER-UNIFIED-ROADMAP.md](MASTER-UNIFIED-ROADMAP.md), [universal-nxm/09-roadmap-goals-and-tasks.md](universal-nxm/09-roadmap-goals-and-tasks.md), and [ROADMAP_STATUS.md](../ROADMAP_STATUS.md).*

**Mission:** Compile, test, trace (`RUST_BACKTRACE=full`), debug, simulate, and verify all core Rust crates, TypeScript/Node packages, Python tools/E2E suites, and the redesigned NEXUS Desktop modern UI (`claude-ui/` + `claude-rust/`) on a full local Windows toolchain host, resolving defects introduced during compiler-less cloud PR waves (PRs #92–#130) and keeping roadmap records honest.

**Model & Usage Routing Policy:**
- Lightweight / mechanical tasks (roadmap inventories, isolated crate/module unit-test fixes, `CLAUDE.md` security header sweep across 26 files, log triage): delegated to `flash_lite` / `flash` subagents or local stdlib Python scripts (zero extra LLM tokens).
- Complex / cross-crate tasks (Ed25519 crypto carry fix, CWE-918 loopback SSRF hardening, `.nxm` v2.1 composite container & file-set integrity, Windows stack/socket/handle semantics, PRs #122–#130 reconciliation, live sandbox simulations & E2E verification): handled on the primary high-reasoning model.

**Async Multi-Agent Git / PR Workflow:**
- Because another LLM agent actively merges PRs onto `origin/main`, all local work is stashed (`git stash push -u`), synced cleanly onto latest `origin/main` (`git fetch origin && git pull --ff-only`), reapplied onto a dedicated PR branch (`git checkout -b ... && git stash pop`), re-verified, and submitted via Pull Request rather than committing directly to `main`.

---

## Verification & Debug Goals Checklist

### Goal 1 — Toolchain, Governance & Roadmap Hygiene
- [x] **G1.1** Verify local toolchains (`rustc 1.99.1`, `cargo 1.99.1`, `node v24.21.0`, `npm 11.19.0`, `python 3.14.10`, `scipy 1.18.1`).
- [x] **G1.2** Verify documentation & roadmap gates (`master-roadmap-check.py` `172/172`, `unx-plan-check.py` `191` tasks, `docs-tests.py` `6/6`, `coverage-audit.py --check` `31/34/13`).
- [x] **G1.3** Create this separate goals ledger and register it in `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` without breaking CI docs gates.
- [x] **G1.4** Reconcile newly verified Rust/UI/E2E/perf results back into `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md`, `docs/ROADMAP_STATUS.md`, `docs/CHANGELOG.md`, and `docs/SECURITY-LOG.md`.

### Goal 2 — New Modern UI (`claude-ui/` + `claude-rust/`) Compilation, Parity & Runtime Verification
- [x] **G2.1** Install locked dependencies and pass `claude-ui` `typecheck`, `vite build`, unit tests (`152` passed, `1` skipped), `check:i18n` (`20` keys), and `contrast` checks.
- [x] **G2.2** Fix `claude-rust-core` compile errors (`RUNTIME_ACTIONS` array length `33→34` in `methods.rs`; byte literal `b'.'` in `p2p_join.rs`).
- [x] **G2.3** Fix `claude-rust-core` test & parity drift (`p2p_join::tests::valid_document_parses` token length `38→43`; add `"cogenticAct"` to `POST_FREEZE_ACTIONS` and regenerate `claude-rust/parity/fixtures.json`).
- [x] **G2.4** Verify `claude-rust` Cargo workspace passes **172/172** tests (`12` Tauri binary + `147` core unit + `13` parity) and `claude-rust` script tests (`27/27`) pass.
- [x] **G2.5** Verify live Chromium rendering of built Modern UI (`http://127.0.0.1:4173/`) across all **16 Main nav views**, **5 interactive flows** (Chat streaming, API playground, Runtime overview/tuner/quorums, Activity audit chain, Settings draft), and **`?first-run` 7-step wizard** with **0 console errors / 0 failed requests**, AND compile native optimized Tauri desktop release binary (`cargo build --release --manifest-path claude-rust/Cargo.toml`, `EXIT=0`).

### Goal 3 — JavaScript/TypeScript Packages & Python Test Suites
- [x] **G3.1** Fix Windows cross-platform test issues in `@nexus-engine/mcp-gateway` (`version.test.ts` shell-free Node+`tsx` invocation) and `scripts/generate-registry.mjs` (`--check` CRLF normalization).
- [x] **G3.2** Verify root JS workspaces build & pass **155/155** tests (`mcp-gateway` `106`, `nexus-cli` `9`, `baseline-runner` `6`, `deprecated/nexus-desktop` `34`) plus `deprecated/desktop-electron` tests.
- [x] **G3.3** Fix Windows stdin CRLF translation in `tests/test_benchmark_http.py` and verify Python unit suite (**164/164** tests, 0 failures), `test_gguf_reader.py`, `fidelity_and_bridge_harness.py`, and all `scripts/verify-*.py` checks pass.

### Goal 4 — Rust Core Workspace Compilation (`crates/*`, 10 Crates + PRs #122–#130)
- [x] **G4.1** Fix all 18 lib + 9 test compile errors in `nexus-detect`.
- [x] **G4.2** Fix all 6 compile errors in `nexus-proxy`.
- [x] **G4.3** Fix all 45 lib + 5 bin/test compile errors in `nexus-ollama`.
- [x] **G4.4** Fix all 160+ compile errors in `nexus-runtime` (plus compile errors in newly synced PRs #122–#130: `speech.rs`, `voice_cascade.rs`, `unx_routes.rs`, `server.rs`) and achieve zero-error workspace build.

### Goal 5 — Full Stack Trace Runtime Debugging (`RUST_BACKTRACE=full`)
- [x] **G5.1** Resolve all 15 runtime test failures in `nexus-detect` (**168 passed, 0 failed, 9 ignored**) plus run `UNX-QA-07` release perf benchmarks (**9/9 passed**, 0–9 ms each).
- [x] **G5.2** Resolve all 22 runtime test failures in `nexus-ollama` (**80 passed, 0 failed**: Windows 8 MiB CLI stack, read+write tail guard, `file-set` canonical sort & linked verification, `verify_blob_range` base anchor, `NXM_V2_MAGIC`, `ROLE_CONTRACTS`, `CapabilityDiff`, altered-signature fail-closed).
- [x] **G5.3** Resolve critical bugs in `nexus-p2p-profile` (Ed25519 carry `self.0[4] += c3`, **13/13** pass), `nexus-proxy` (`CWE-918` `0x7f000001` raw authority loopback check, **55/55** pass), and all runtime/integration test failures in `nexus-runtime` (incl. PRs #122–#130: `speech.rs` `f64` WER/CER, `media_safeguards.rs` kebab-case serde, `decode_loop` page indexing, Windows `413` bounded drain, `jobs.rs` serde default, relative path & download progress events, `server.rs` PR #130 `Result`/download fixes) -> full workspace **`730 passed, 0 failed, 13 ignored` (`EXIT=0`)**.

### Goal 6 — Simulation, Sandbox, E2E & Security Verification
- [x] **G6.1** Build release binaries (`cargo build --release --workspace`, `EXIT=0`) and run live sandboxed simulation of `nexus-runtime.exe` (`14/14`), `nexus-proxy.exe --mock-ollama` (`6/6`), and `nexus-ollama.exe --help` (`EXIT=0`) — **21/21 PASS**.
- [x] **G6.2** Resolve all 14 Opaque-Box E2E issues (install `scipy 1.18.1`, fix `dev`-dep filter in `T2-F01-02`, add 25 `CLAUDE.md` security headers for `T1-F20-04`) and pass **`234/234` (0 failed)** across Tiers 1–4.
- [x] **G6.3** Pass Tier 5 adversarial security suite (`tests/security/run_tier5.py`, `EXIT=0`), live Rust↔Gateway security integration (`tests/security/run_gateway_proxy_integration.mjs`, `EXIT=0`), and live dependency/secret scan (`scripts/advisory-scan.py`, 795 packages, 0 secrets, `EXIT=0`).
- [x] **G6.4** Generate comprehensive stack-trace debug and verification report.

### Goal 7 — Async Git Sync & Pull Request Preparation
- [x] **G7.1** Synced cleanly with concurrent PRs #122–#130 via `git stash push -u` → `git pull --ff-only origin main` → `git checkout -B fix/pc-build-test-debug-ui-verification main` → `git stash pop` (0 merge conflicts).
- [x] **G7.2** Opened & merged PR #131 (`ded26bd`) cleanly onto `main`.

### Goal 8 — Wave 2 Verification (PRs #132–#135: `RUN-25`, `RUN-08`, `RUN-09`, `QA-06`) + Fresh Modern UI Screenshots
- [x] **G8.1** Fast-forward synced `main` through PR #131 (`ded26bd`), PR #132 (`RUN-25` memory arbiter), PR #133 (`RUN-08` job queue/leases/arrays), PR #134 (`RUN-09` image backend contract), and PR #135 (`QA-06` switching-storm tests, `074aa7c`).
- [x] **G8.2** Fixed all 13 compile errors across PRs #132–#135 (`server.rs` duplicate `memory_arbiter` field vs `backend_memory_arbiter`, `group_size` `u32→usize`, `plan_image_pipeline` `ApiError` map, `std::cell::RefCell`; `jobs.rs` `RwLockReadGuard` deref, `E0502` borrow conflict, cyclic async `Send` recursion in `on_job_terminal`; `image_backend.rs` `ref prompt`; `runtime_integration.rs` `4_000_000_000u64` literals).
- [x] **G8.3** Caught & fixed **2 real behavioral bugs** in `RUN-08`: `create_child` never set `child.parent = Some(parent_id)` (preventing array parent jobs from ever completing in production), and `record_child_terminal` checked only the last child's `child_ok` instead of all children; plus fixed `memory_arbiter` test order/count/`oks` counter, `image_backend` `error.message` envelope assertions, preview race assertion, and `memory_arbiter.rs` `CWE-400` header placement (`T1-F20-04`).
- [x] **G8.4** Verified full Rust workspace **`744 passed, 0 failed, 13 ignored`**, `cargo build --release -p nexus-runtime` (`EXIT=0`), `7/7` live release-binary HTTP probes against `RUN-25` & `RUN-08`, E2E `F-20` (`15/15`), and all governance gates.
- [x] **G8.5** Captured **10 fresh `1312×816` Modern UI screenshots** (`nexus_desktop_01_home.png`..`nexus_desktop_10_first_run.png`) from live `vite preview` (0 console/network errors), updated `docs/screenshots/`, `site/screenshots/` (`01`–`06`), and embedded the live gallery in `docs/features/claude-desktop.md`; merged via PR #138 (`b84827e`).

### Goal 9 — Wave 3 Verification (PRs #139–#157: `CMP-09/10`, `RUN-10/11/18`, `API-09`, `DSK-05/06`, `RSH-01..09`, `SEC-14/17`, `FMT-13/17`)
- [x] **G9.1** Fast-forward synced `main` through PRs #138–#157 (`1d2c9f0`, 19 new PRs, 12,230+ lines across 73 files).
- [x] **G9.2** Fixed all 35 Rust compile errors across `nexus-ollama` (`composite_v21.rs`, `composite_sbom.rs`) and `nexus-runtime` (`realtime.rs`, `production.rs`, `dataset_formats.rs`, `dataset_intake.rs`, `server.rs`).
- [x] **G9.3** Caught & fixed **3 real production behavioral bugs**: (1) 4-byte Parquet `body_start` offset bug (`offset as usize + pt.i`) in `dataset_formats.rs` breaking all 5 Parquet golden decoders; (2) doubled-subdirectory path bug in `unx_routes.rs` `/v1/nexus/datasets/import` breaking nested `wavs/metadata.csv`; (3) `handle_jobs_audio_post` silently dropping video-only `frames`/`fps` instead of refusing `frames-not-allowed-for-audio`.
- [x] **G9.4** Installed `scikit-learn`, verified all 10 `scripts/verify-*.py` checks (`dsk03` 8/8, `dsk04` 27/27, `dsk05` 53/53, `dsk06` 26/26, `fmt17`, `rsh07` 31/31, `run18`, `sec14`, `sec17`) and all Python weight-compiler research tests (`test_qat_ternary_study.py` 12/12, `test_lowbit_ffn_tiling_study.py` 12/12).
- [x] **G9.5** Verified full Rust workspace **`797 passed, 0 failed, 13 ignored`**, `cargo build --release -p nexus-runtime -p nexus-ollama`, **8/8 live release-binary HTTP sandbox probes**, E2E `F-20` (`15/15` after adding 7 missing `CLAUDE.md` headers), and all governance gates (`master-roadmap-check.py` `179/179`).
- [x] **G9.6** Stash-sync against latest `origin/main`, open PR, double-check mergeability/gates, and merge cleanly onto `main`.

---

## Live Defect & Stack Trace Ledger

| # | Area | Defect Found | Root Cause | Status |
|---|---|---|---|---|
| 1 | `claude-rust-core` | Compile + test/parity failures (`methods.rs`, `p2p_join.rs`, `parity.rs`) | Array len 33 vs 34 (`cogenticAct`); `u8 == '.'`; 43-char token miscounted as 38; `cogenticAct` missing from `POST_FREEZE_ACTIONS` & stale `fixtures.json` | Fixed & verified (`172/172` + release build) |
| 2 | `mcp-gateway` / `nexus-cli` / Python | Windows test failures (`version.test.ts`, `generate-registry.mjs`, `test_benchmark_http.py`) | POSIX `.bin/tsx` direct spawn; CRLF mismatch on `--check`; `text=True` `\n→\r\n` stdin pipe translation | Fixed & verified (`155/155` JS, `164/164` Py) |
| 3 | `nexus-p2p-profile` | `verifies_upstream_p2p_ai_ed25519_adverts_and_probe` failed (`bad_signature`) | **Real crypto bug (`CWE-347`)**: dropped carry `c3` in `Fe::carry()` (`self.0[4] += c3;` missing in `node_core.rs:293`) | Fixed & verified (`13/13` pass) |
| 4 | `nexus-proxy` | 6 compile errors + `offline_on_allows_only_loopback` failed on `http://0x7f000001/api/tags` | Missing `ProxyError`/`offline_policy`; **Real SSRF bug (`CWE-918`)**: WHATWG `Url::parse` normalized `0x7f000001` to `127.0.0.1` | Fixed & verified (`55/55` pass) |
| 5 | `nexus-detect` | 18 lib + 9 test compile errors; 15 runtime test failures | Missing `hex`/`base_groups()`; `RuleHit`/`ChosenTag` drift; pre-split comma filter on trigger words; full-path vs filename match; `.npy` v2/v3 header len; non-ZIP `.npz` fail-open; `UNX-DET-16` remote trust cap; `upconv` filter order; CRLF | Fixed & verified (`168/168` + `9/9` release perf) |
| 6 | `nexus-ollama` | 45 lib + 5 bin/test compile errors; 22 runtime test failures | Missing `&P256_P` in ECDSA `point_add`; Windows 1 MiB CLI stack overflow; Windows write-only read `OS error 5`; **`ingest_file_set` unsorted concat corruption**; `identity_root_sha256` stale after member offsets; linked `file-set` missing in `verify_composite`; `NXM_V2_MAGIC` vs `LOCATOR_MAGIC`; `verify_blob_range` base anchor; `backbone`/`draft` contracts; `UNX-SEC-05` altered-sig fail-closed | Fixed & verified (`80/80` pass) |
| 7 | `nexus-runtime` (PRs #92–#121) | 160 compile errors + 26 runtime/integration failures | `models_dir_pb` move; missing `From<nexus_ollama::Error>` & `handle_v1_nexus_hub_lookup`; `decode_loop` per-token page-table overflow; Windows `413` TCP `10053` RST; `sandboxed_converter` `.pth` confinement; `jobs.rs` `#[serde(default)]` & relative path; Windows `/bin/true` paths; `anthropic_error_kind` 404; Windows `no-network` layers; 15 standalone module drifts | Fixed & verified (`324/324` + 3 Linux ignored) |
| 8 | `nexus-runtime` (PRs #122–#127) | 4 compile errors + 5 runtime/integration failures | Unescaped `"` in `speech.rs:393`; missing `Deserialize` in `voice_cascade.rs`; `to_bytes` cast + `.into_response()` in `unx_routes.rs`; `speech.rs` `f32→f64` WER/CER + 4-word test; **`media_safeguards.rs` `snake_case` vs `kebab-case` serde mismatch** (`"research-lab"`, `"voice-cloning"`) + 7 locked-core count | Fixed & verified (`324/324` pass) |
| 9 | Opaque-Box E2E (`T1–T4`) | 14/234 initial failures (`scipy`, `T1-F20-04`, `T2-F01-02`) | `scipy` not installed; 26 new PR files missing `CLAUDE.md` header citation under char 1500; DAG check included test-only `dev`-dep `nexus-detect → nexus-ollama` | Fixed & verified (`234/234` pass) |
| 10 | `nexus-runtime` / `scripts` (PRs #128–#130) | 8 compile errors + 2 runtime test failures + `verify-dsk04` crash + `T1-F20-04` | `Result` alias 2 args & `finish_completed` signature in `server.rs`; hardcoded `/home/user/nexus-engine` in `verify-dsk04-requirements.py`; missing header in `generation_record.rs`; 22-vs-11 byte hex slice & `e["kind"]` vs `e["event"]` in `runtime_integration.rs` | Fixed & verified (`730/730` workspace + `27/27` DSK-04) |
| 11 | `nexus-runtime` / Modern UI (PRs #132–#137) | 18 compile errors + 5 runtime test failures + **4 real behavioral bugs** + `T1-F20-04` + outdated UI screenshots | Duplicate `memory_arbiter` field, `plan_image_pipeline` `ApiError`, `RefCell` in `server.rs`; `ref prompt` in `image_backend.rs`; `on_job_terminal` cyclic async `Send`; **`create_child` omitted `child.parent`**; **`record_child_terminal` ignored earlier failed children**; **`ImagePipeline.refusals` discarded**; **`request_cancel` didn't drain queued jobs** | Merged via PR #138 (`745/745` + 10 fresh UI screenshots) |
| 12 | `nexus-runtime` / `nexus-ollama` / Research (PRs #139–#157) | 35 compile errors + 15 runtime test failures + **3 real production bugs** + 7 missing `T1-F20-04` headers + missing `sklearn` | `SessionState`/`PiiScanSummary` `Default`; `Thrift::zigzag`/`i32` casts; **`dataset_formats.rs:836` missing `offset as usize +` (4-byte Parquet corruption across all 5 types)**; **`unx_routes.rs:2940` doubled-subdir root breaking nested `wavs/metadata.csv`**; **`handle_jobs_audio_post` silently dropping `frames`/`fps`**; `capability_graph` router policy; `server.rs` `error.message`/roles/404 | Fixed & verified (`797/797` workspace + `8/8` live release probes + all 10 `verify-*.py`) |
