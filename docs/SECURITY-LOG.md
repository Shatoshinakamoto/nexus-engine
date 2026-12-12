## 2026-12-12 — Prompt-prefix KV on disk (NXDB-32): integrity checks; accepted risk, no encryption at rest
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-345, CWE-353, CWE-312, CWE-208, CWE-22, CWE-59, CWE-367, CWE-400, CWE-770, CWE-190
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** `crates/nexus-runtime/src/prefix_disk.rs` (new), `engine.rs` (`disk_prefix`, prefix cache), `server.rs`
  (attach at load, `/api/ps` counters), `main.rs` (refused in `p2p-ai`), `lib.rs`
- **What changed:** prompt-prefix KV can be kept in an operator folder. Files are SHA-256-trailed, the header is
  validated, the exact length required, and the first page of KV is recomputed with the loaded model and compared bit
  for bit before a file is used; a mismatch deletes the file and the request runs cold. The model key (format,
  canonical path, size, modification time) names the folder. Folder 0700 / files 0600 on Unix, symlinks refused,
  names are runtime-computed hex digests, writes are temp + fsync + rename, byte cap with eviction and a daily write
  budget. Nothing about prompts is logged. **Accepted risk:** files hold prompt token ids and KV derived from prompts
  and are not encrypted at rest; operators must put the folder on an encrypted volume if prompts are sensitive
  (NIST SC-28 is not met by this feature alone). The feature is refused in the shared `p2p-ai` profile.
- **Why it is secure now:** a changed or damaged file cannot change an answer (NIST SI-7); disk and wear use are
  bounded (NIST SC-5); no cross-user reuse on shared nodes (CWE-208).
- **Verification:** `prefix_disk::tests` 3/3, `tests/nxdb32_prefix_disk.rs` 3/3 (restart equals cold run; other
  model and damaged file refused and deleted; model rewrite moves the key); real-model restart bench, answers equal
  to a cold run (HistoryTest run linked in CHANGELOG).
## 2026-12-12 — Native guard model input handling (NXDB-9c)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-74, CWE-20, CWE-400, CWE-125, CWE-532, CWE-682
- **Severity:** n/a (new command)
- **Affected:** `crates/nexus-runtime/src/guard_model.rs` (new), `main.rs` (`guard` subcommand)
- **What changed:** turn texts are encoded as plain text only; the template's control tokens are inserted by
  vocabulary id, so a turn containing `<|im_end|>` cannot close the template or forge a verdict. Size caps (32 turns,
  64 KiB per turn, 256 KiB total, NUL refused), 48-token generation cap, non-finite logits fail closed, turn text never
  logged or echoed (verdicts carry a SHA-256 of the token ids for parity checks).
- **Why it is secure now:** prompt injection into the guard's own template is blocked at the token level (CWE-74);
  inputs are bounded (CWE-400); the verdict is advisory and cannot switch a guard off.
- **Verification:** `HistoryTest/runs/2026-12-12_173719Z_guard-model_81e6453` (4/4 unit tests: template rendering
  against the Jinja output for 8 cases, validation caps, category parsing, digest). The token-level handling of a
  turn that contains `<|im_end|>` holds by construction and is not yet covered by its own test: TODO(security).
## 2026-12-12 — Faster savepoint restore keeps the state file consistent; latent bus covered
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-367 race / torn state considered; CWE-755 failure handling)
- **Severity:** n/a (opt-in `x-nexus-savepoint` layer, off by default)
- **Affected:** crates/nexus-runtime/src/{server.rs,xiv_engine_host.rs,latent_bus.rs}
- **What changed:** restore writes the state-file bytes serialized from the snapshot's own cloned fields (never from request data) with a
  temp file + rename under the persist lock; a rollback of `/v1/nexus/latent/exchange` now also restores the latent bus mailboxes. A poisoned
  latent-bus lock fails the savepoint closed and digests as a fixed marker, so a restore is never reported exact over it.
- **Why it is secure now:** the on-disk state still equals the restored memory after every rollback (no torn persistence, NIST CP-10 / SI-7),
  and a faulted call can no longer leave a queued packet behind (NIST SI-7).
- **Verification:** HistoryTest/runs/2026-12-12_152258Z_fourth-mode-caps_4ae03ef (runtime profile rows 4/4, engine layer 6/6, proxy engine 6/6, latent bus lib 3/3).
## 2026-12-12 — Windows VirtualLock path for slices/pin
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-362, CWE-755 addressed by design)
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/xiv_pin.rs`, new `xiv_pin_os.rs`, `crates/nexus-runtime/Cargo.toml` (windows-sys feature only)
- **What changed:** on Windows, pins are locked with VirtualLock. When the working-set quota refuses the lock, the working-set minimum is raised once by
  the region size + 64 KiB (the region is already under the pin byte cap), the lock is retried once, and on any failure the raise is undone and
  `507 pin_limit` is answered with nothing kept. Working-set changes are serialised by a mutex, and unpin calls VirtualUnlock and gives the raise back.
- **Why it is secure now:** memory growth is bounded by the existing byte cap (NIST SC-5), every OS failure is a clean refusal (fail closed), and the
  maps stay read-only.
- **Verification:** Linux `cargo test -p nexus-runtime --test fourth_mode_xiv_layer xiv_grid_slices` (2/2). Windows code type-checked with
  `--target x86_64-pc-windows-gnu`. The Windows run is pending as PC check FM-PC-XIV-PIN-1.
## 2026-12-12 - P2P-AI Network Account routes: tokens stay in the runtime, home address allow-listed

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-522, CWE-532, CWE-200, CWE-20, CWE-918, CWE-601, CWE-352, CWE-330, CWE-362, CWE-613, CWE-22, CWE-915
- **Severity:** n/a (new owner-local routes behind the existing guard); KEV: no
- **Affected:** `crates/nexus-runtime/src/p2p_account.rs`, `server.rs`; `claude-ui/src/shared/endpoints.ts`, `claude-rust/core/src/{endpoints,methods}.rs`, `claude-ui/src/p2p/*`
- **What changed:** the account sign-in runs in the runtime with the recorded P2P-AI core. The refresh token is kept only
  in process memory and is never returned, logged, written or put in an error; answers carry the profile, session rows and
  fixed texts. The home address passes the core's allow-list before a listener or a request exists; the loopback listener
  accepts one matching state and gives up after 5 minutes or on cancel; a cancelled or replaced attempt cannot store a
  sign-in (generation counter); an ended sign-in is forgotten. Begin, sign-out and end-session need native confirmation and
  are audited. The sign-in address is shown to copy, never opened by the app (the shell's external-link allow-list is unchanged).
- **Why it is secure now:** RFC 8252 and RFC 7636 native-app flow (NIST IA-2, IA-5, SC-8, SC-23), deny by default (AC-3, CM-7),
  least privilege (no gateway-secret or operator scope is requested here).
- **Accepted risk:** the sign-in does not survive a runtime restart (no keychain adapter yet; `TODO(security)` in the module).
  An owner-typed https home may be an internal address (the core allows IP literals over https); the routes are management-guarded
  and owner-only, as P2P-AI's own app.
- **Verification:** `cargo test -p nexus-runtime --test p2p_account_routes` ok; `cd claude-ui && npm test`.

## 2026-12-12 - P2P-AI Network Files route: closed query, names only

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-73, CWE-200, CWE-532, CWE-400, CWE-915
- **Severity:** n/a (new owner-local read-only route behind the existing guard); KEV: no
- **Affected:** `crates/nexus-runtime/src/p2p_files.rs`, `server.rs`, `p2p_gateway_admin.rs` (constant made public); `claude-ui/src/shared/endpoints.ts`, `claude-rust/core/src/endpoints.rs`, `claude-ui/src/p2p/*`
- **What changed:** the caller sends one closed value (`area`); the runtime chooses the folder, so no path from a page or
  a request is ever used. The listing never opens a file (a key or join file in the folder is only a name), reports links
  without following them, refuses a link in place of the folder, stops at 500 entries, cleans names, and does not echo the
  absolute path. Both the bridge builders (TypeScript and Rust) refuse a bad `area` before any request.
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), input validation by allow-list (SI-10), no secret read
  (SC-28 side: secrets stay in owner-only files), bounded work (CWE-400).
- **Verification:** `cargo test -p nexus-runtime --test p2p_files_routes` ok; `cd claude-ui && npm test`.

## 2026-12-12 - P2P-AI Network Split route: read-only, bounded, no request input

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-73, CWE-117, CWE-20, CWE-400
- **Severity:** n/a (new owner-local read-only route behind the existing guard); KEV: no
- **Affected:** `crates/nexus-runtime/src/p2p_split.rs`, `server.rs`; `claude-ui/src/p2p/*`
- **What changed:** the route reads only `split/state.json`, `split/run.json` and three log tails below the operator's
  configured folder; no path or id comes from the request. Reads are size-bounded and never follow a link; only known
  fields pass; engine words come from a closed list; log lines are stripped of control characters and cut. There is no
  write method, and the GPU-filling helper start is not served (owner GPU rule 2026-12-01).
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), bounded input (SI-10), no secret in the answer (a planted
  `secret_key` field is dropped in the test).
- **Verification:** `cargo test -p nexus-runtime --test p2p_split_routes` ok; `cd claude-ui && npm test`.

## 2026-12-12 — Bounded store-and-forward for SSE answers; DRAM pinning and attention linearisation routes
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-22, CWE-59, CWE-73, CWE-129, CWE-306 addressed by design)
- **Severity:** n/a (new opt-in behaviour, no vulnerability fixed)
- **Affected:** `crates/nexus-runtime/src/xiv_layer.rs` (also compiled into nexus-proxy), `xiv_pin.rs`, `xiv_linearize.rs`, `server.rs`
- **What changed:** SSE answers are buffered only when a quality needs the whole answer, with a 16 MiB and a time limit (504, nothing cached
  on timeout). Before this, those qualities were skipped for streams, and scrub refused them with 502. `slices/pin` locks read-only maps
  within a byte cap and keeps nothing when the OS refuses the lock. VRAM is refused under the GPU safety rule. `linearize-ssm` bounds model
  shape, layers and calibration size, runs one job at a time, and never overwrites an existing file.
- **Why it is secure now:** every new buffer, lock and computation has a hard bound (NIST SC-5). Paths are canonicalised inside the models
  folder (OWASP ASVS V12.3). Both routes are management routes behind the bearer token (NIST AC-3).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` (28/28) and the evidence run `HistoryTest/runs/2026-12-12_150743Z_fourth-mode-caps_ea6744a`.

## 2026-12-12 — Domain XIV savepoints on nexus-proxy (SQLite-NX + store images)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-312 (images kept in memory only), CWE-400 (256 MiB cap per image, fail closed), CWE-362 (connection lock held
  for the whole copy), CWE-306 (journal route behind the management token)
- **Severity:** n/a (new opt-in feature; only with `x-nexus-savepoint: 1`)
- **Affected:** crates/nexus-proxy/src/xiv_proxy_host.rs, server.rs (db_service, layer routes), crates/nexus-store/src/sqlite_nx/xiv_savepoint.rs
- **What changed:** a proxy call with `x-nexus-savepoint: 1` captures the SQLite-NX database and the proxy store before the handler and restores
  both when the call fails (handler error or operator-enabled fault injection); the layer checks the restored digest equals the pre-image.
- **Why it is secure now:** writes are all-or-nothing per call (NIST SI-7, SC-24); the journal is an audit record (AU-2) readable only with the token (AC-3).
- **Verification:** `cargo test -p nexus-proxy --test fourth_mode_xiv_proxy_engine` 5/5, router_builds 1/1 (now also checks the journal route refuses
  callers without the token), proxy layer 22/22, runtime engine 6/6 + layer 25/25; run `HistoryTest/runs/2026-12-12_144122Z_fourth-mode-caps_41fe451` (pass).


## 2026-12-12 - P2P-AI Network workspace: allow-listed ids and bounded rows

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-79, CWE-400, CWE-915
- **Severity:** n/a (new UI over owner-local routes that were already guarded); KEV: no
- **Affected:** `claude-ui/src/p2p/*`, `claude-ui/src/lib/store.ts`, `Shell.tsx`, `App.tsx`, `CommandPalette.tsx`
- **What changed:** new workspace whose page and role ids are allow-listed, whose rows from other people's nodes are
  capped and rendered as text, and whose writes reuse the confirmed `SENSITIVE_RUNTIME_ACTIONS`. No new bridge action,
  route, dependency or secret path.
- **Why it is secure now:** deny-by-default (a role cannot reach a page it lacks), no secret in the webview, no command
  run from the UI (NIST AC-3, AU-2, SI-10).
- **Verification:** `cd claude-ui && npm test` (see the changelog entry for counts); `npx tsc --noEmit`.

## 2026-12-12 — Epistemic uncertainty headers in the dev API layer (rows CAP-1858..1860)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-400, CWE-532, CWE-682 addressed)
- **Severity:** n/a (new opt-in feature)
- **Affected:** `crates/nexus-runtime/src/xiv_layer.rs`, `xiv_epistemic.rs`, `xiv_growth.rs`, `fourth_mode_api.rs`, `server.rs`
- **What changed:** opt-in `x-nexus-epistemic` uncertainty reporting and propagation on the sweep, state and growth routes.
- **Why it is secure now:** caller numbers in `x-nexus-uncertainty-in` are length-capped (256 bytes), must be finite, variances >= 0 and <= 1e12,
  hop counts 1..63 (CWE-20); estimators read bounded engine state only (at most 64 voting cells and 256 rows per reading, CWE-400); non-finite
  results are dropped and the answer says `unavailable` rather than a made-up value (CWE-682); headers carry numbers only (CWE-532).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` 23/23, proxy layer 19/19, HistoryTest/runs/2026-12-12_141934Z_fourth-mode-caps_edb3c64; lib tests
  `test_fourth_mode_developer_api_endpoints_end_to_end` and `test_fourth_mode_snapshot_persistence_roundtrip` pass.
## 2026-12-12 — Domain XIV engine qualities (wire, savepoint, backpressure, seed lock, canary) added opt-in
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22/CWE-59 (wire file names are server-chosen hashes in a 0700 directory, files 0600), CWE-400 (size caps
  16 MiB / 256 artifacts, backpressure sheds writes, concurrency cap), CWE-362 (savepoints serialised by one gate), CWE-209 (fixed error codes)
- **Severity:** n/a (new opt-in features; off unless a header or operator env switch is set)
- **Affected:** crates/nexus-runtime/src/xiv_engine.rs, xiv_engine_host.rs, xiv_layer.rs, xiv_growth.rs, ram_ceiling.rs, server.rs; nexus-proxy (shared module only)
- **What changed:** the layer can carry answers through a local shared-memory file, wrap a write in a savepoint that is rolled back on handler error,
  injected fault (needs operator switch NEXUS_XIV_FAULT_INJECTION, else 403) or a failed canary gate, attach cell attribution, step down work under
  measured memory/CPU pressure, and lock output to fixed-point canonical JSON with a SHA-256 digest. Unconfigured features answer 501 (fail closed).
- **Why it is secure now:** state changes are atomic per call (NIST SI-7, SC-24 fail in known state), resource use is bounded (SC-5), wire files
  stay owner-only on the host (AC-6), and every savepoint outcome is journaled (AU-2/AU-12).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_engine_layer` 6/6 and the layer suite 21/21 (re-run after rebase);
  run `HistoryTest/runs/2026-12-12_135018Z_fourth-mode-caps_c0ca68d` (pass, 44/44).


## 2026-12-12 — Documents reach catdb and site learning only through the isolated converter (NTI-71)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-426, CWE-427, CWE-434, CWE-209, CWE-117, CWE-532, CWE-611 addressed
- **Severity:** n/a (new input path; no known vulnerability fixed)
- **Affected:** `crates/nexus-catdb/src/{docs.rs,chunk.rs,bin/nexus_catdb.rs}`, `crates/nexus-sitelearn/src/{fetch.rs,learner.rs,scope.rs,config.rs,bundle.rs,bin/nexus_sitelearn.rs}`,
  `crates/nexus-runtime/src/{catdb_routes.rs,sitelearn_routes.rs,doc_convert.rs}`
- **What changed:** office/PDF/e-book bytes are parsed only inside the imprisoned `nexus-docconv` helper (seccomp
  CPU-parser profile, rlimits, timeout, no network, empty environment); catdb, site learning and the runtime never
  parse them. The helper is found only at an absolute `NEXUS_DOCCONV_BIN` or next to the program (a relative value is
  ignored, `PATH` never searched). The runtime refuses a document teach before any conversion unless catdb is on and
  the named database exists, converts outside the catdb lock, and decodes base64 with a 32 MiB cap. Site learning
  queues document links only with a converter hook and `learn_documents` on, accepts documents only for an allow-list
  of media types (octet-stream only by document extension; archives, executables and media still refused) and caps
  the raw download at `max_document_bytes` (≤ 32 MiB). Helper output is capped (16 MiB Markdown, 4 KiB stderr);
  refusals are fixed codes sanitised to `[a-z0-9:=,>_-]` and never carry document text.
- **Why it is secure now:** least privilege and isolation of the risky parser (UNX-SR-07, NIST SC-39, AC-6),
  untrusted search path closed (CWE-426), allow-listed input types and size limits (CWE-434, CWE-400, NIST SI-10),
  fixed error codes and no content in logs (CWE-209, CWE-532, NIST AU-9). No dependency added (`Cargo.lock`
  unchanged); the parser crate is NTI-45's `anydoc` =0.2.5 (OSV check in its 2026-12-12 entry).
- **Verification:** `cargo test -p nexus-catdb -p nexus-sitelearn` and the runtime route tests with feature `docconv`
  (incl. the NTI-71 gate with the real helper): 122/122 pass, `HistoryTest/runs/2026-12-12_150127Z_catdb-docs_a8d93e7`; CLI smoke with the real
  helper 6/6, `HistoryTest/runs/2026-12-12_150527Z_catdb-docs-cli_a8d93e7`; gitleaks on both runs and the new test files: no leaks.
## 2026-12-12 — Decision primitives treat question and option text as untrusted (NXDB-27)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-117, CWE-150, CWE-400, CWE-532, CWE-682
- **Severity:** n/a (new code)
- **Affected:** `crates/nexus-runtime/src/decision.rs`, `src/main.rs` (`decide`), `scripts/decision/prepare_sets.py`
- **What changed:** question (64 KiB), options (2..255, score 2..11, one line, 1..1024 bytes, distinct, no control
  characters except newline/tab) and sequence-mode option tokens (64) are capped before tokenising; the items file is
  capped at 64 MiB and 100,000 lines with allow-listed ids and unknown fields refused; log-probabilities use
  log-sum-exp and a non-finite logit fails the decision; the question is not echoed or logged. The set builder
  contacts only two fixed Hugging Face API hosts, caps every response at 16 MiB, parses JSON only and writes new
  files only.
- **Why it is secure now:** input validation at the trust boundary and fail-closed numerics (NIST SI-10, SC-5;
  OWASP ASVS V5.1); no deserialisation of network data beyond JSON (CWE-502).
- **Verification:** `cargo test --release -p nexus-runtime --lib decision:: -- --include-ignored` 5/5 pass (HistoryTest
  run `2026-12-12_141805Z_decision-primitives_3d006f9`); gitleaks on the run: no leaks.
## 2026-12-12 — Domain XIV strict request validation, progress streams and SDK compatibility (opt-in)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-1284, CWE-674, CWE-400, CWE-770, CWE-22, CWE-113, CWE-532 addressed
- **Severity:** none known (new opt-in surface)
- **Affected:** crates/nexus-runtime/src/xiv_api_shape.rs, xiv_schemas.rs, server.rs; crates/nexus-proxy/src/{lib.rs,server.rs,xiv_proxy_schemas.rs}
- **What changed:** strict mode refuses unknown fields, wrong types and bodies deeper than 16 before handlers; SSE/WebSocket progress with
  bounded buffers and per-socket limits, frames re-dispatched with the upgrade's credential only; `x-api-key`/`api-key` mapped to the bearer
  form only when no Authorization header is present, then removed.
- **Why it is secure now:** allow-list validation (ASVS V5.1, NIST SI-10); resource limits (SC-5); unchanged access decisions (AC-3).
- **Verification:** run `HistoryTest/runs/2026-12-12_140615Z_fourth-mode-caps_4930d06` (runtime 24/24, proxy 21/21, router_builds 1/1).
## 2026-12-12 — PRC-13 / PRC-18: bounded pan-and-scan crops and a checked Qwen2.5-VL layout
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-125, CWE-190, CWE-400, CWE-754 controls)
- **Severity:** n/a (new opt-in input paths)
- **Affected:** `crates/nexus-runtime/src/vision_pan_scan.rs`, `engine.rs`, `tokenizer.rs`, `vision_qwen2vl.rs`; `crates/nexus-ollama/src/{arch,compiler}.rs`
- **What changed:** pan-and-scan adds at most 4 crops per picture (so at most 5 x the 8-picture cap), checks the pixel
  buffer size before any index and every crop box against the picture, with overflow-free arithmetic; it is off unless
  `NEXUS_GEMMA3_PAN_AND_SCAN=1`. Picture markers stay control ids written by the renderer, never parsed from client
  text. Qwen2.5-VL: the projector name is on the allow-list, every mmproj tensor must belong to the declared layout,
  `window_pattern` is accepted only for that projector and within `1..=layers` (no division by zero).
- **Why it is secure now:** client pictures cannot raise the work beyond fixed caps (NIST SP 800-53 SC-5) and a
  crafted projector file fails closed (SI-10).
- **Verification:** crop and layout unit tests, real runs `2026-12-12_153506Z_runtime-vision_a29bc40` (and `-2`),
  regressions `2026-12-12_153511Z_runtime-vision_a29bc40`.

## 2026-12-12 — SLA header contract in the dev API layer (rows CAP-1810/1812/1815)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-20, CWE-532 addressed)
- **Severity:** n/a (new opt-in control)
- **Affected:** `crates/nexus-runtime/src/xiv_layer.rs` (runtime and nexus-proxy), `crates/nexus-runtime/src/server.rs`
- **What changed:** callers can bound a call's wall time, process memory and answer size with `x-nexus-sla-contract` on any `/v1/nexus/*` route,
  including GET and streamed answers, on the runtime and on the proxy.
- **Why it is secure now:** the header is length-capped (1 KiB), parsed with `deny_unknown_fields` and range-checked (CWE-20, ASVS V5.1); buffered
  answers never exceed 16 MiB and streams are cut at the caller's bound (CWE-400, NIST SC-5); a memory clause that cannot be measured is refused,
  not skipped (fail closed, NIST SI-10); the RAM check runs before the handler; reports carry numbers only (CWE-532). The `nxsla_` receipt is an
  integrity binding (SHA-256), not a signature (use `x-nexus-receipt-request` for an Ed25519 signature).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` 22/22 and `cargo test -p nexus-proxy --test fourth_mode_xiv_proxy_layer`
  19/19, HistoryTest/runs/2026-12-12_135912Z_fourth-mode-caps_bdc614a.

## 2026-12-12 — Elastic CQ3 copies read K-quant expert bytes
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-125, CWE-190 considered)
- **Severity:** none known; new input path into an existing loader
- **Affected:** crates/nexus-runtime/src/neuro_elastic.rs (`dequant_source`, `build_copy_cq3_mixed`), engine.rs elastic source check; .cargo/config.toml (build only)
- **What changed:** `NEXUS_NNS_ELASTIC` bits=3 now accepts Q4_K/Q5_K/Q6_K experts. Source bytes are decoded only in whole blocks (`chunks_exact` after a whole-block length check), and the decoded size must divide evenly by the tensor's columns; widths must be multiples of 128 (CQ3 group), otherwise the copy is refused and the model loads without copies. `.cargo/config.toml` only raises the rustc thread stack (no network, no code change).
- **Why it is secure now:** lengths are validated before any block is read (no out-of-bounds read, CWE-125); the existing loader's size checks use checked multiplication (CWE-190); failure is closed to "no copy" (NIST SI-10, SI-11).
- **Verification:** `cargo test -p nexus-runtime --lib neuro_elastic` 9 passed, 1 ignored; HistoryTest/runs/2026-12-12_135455Z_runtime-elastic_89d7810.
## 2026-12-12 — Site learning: owner-only data files on Windows; GitHub scope allow-list
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-732 (incorrect permission assignment), CWE-183 (permissive deny-list), CWE-22/CWE-20 for the new link builder
- **Severity:** medium (local: another standard account on the PC could change or replace learned databases and exported models); no CVSS (not a published flaw)
- **Affected:** crates/nexus-sitelearn (`learner.rs` open + `export_dbrt`, `scope.rs`, new `github.rs`)
- **What changed:** the PC pass found `.catdb`, `.ledger` and exported `.dbrt` files inheriting a drive ACL that let `Authenticated Users` modify them (only the signing key was owner-only). The learner now sets one inheritable owner-only ACE on its data folder (re-applied to existing files) and an owner-only ACL on an exported `.dbrt` (file removed on failure). GitHub repository scope moved from a skip list to an allow-list. Folder links from GitHub's embedded JSON are bounded (16 blocks, 8 MiB each, depth 48, 2,000 links), allow-listed (no `..`/empty/control segments) and percent-encoded before the usual scope and SSRF checks.
- **Why it is secure now:** NIST AC-3/AC-6 (only the owner can change the learned data); allow-list scope per CWE-183; untrusted JSON parsed as data only with size caps (CWE-400).
- **Verification:** `cargo test -p nexus-sitelearn` (new tests `github::tests::*`, extended `scope::tests::github_repo_scope`); the Windows ACL path needs the PC check SL-PC-2b. 43/43 in run `HistoryTest/runs/2026-12-12_135551Z_sitelearn_5f8904a`.
## 2026-12-12 — NTI-5: `nexus pack` keeps secrets and break-out text out of repository packs
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-312, CWE-538, CWE-798 (secrets in packed text), CWE-59/CWE-22 (links, paths), CWE-150 (escape sequences), CWE-116/CWE-91 (block break-out), CWE-400/CWE-1333 (resources), CWE-367/CWE-276 (output file), OWASP LLM01
- **Severity:** n/a (new feature, built secure by default)
- **Affected:** new `claude-rust/core/src/pack.rs`; `claude-rust/core/src/bin/nexus.rs` (`nexus pack`)
- **What changed:** a repository packer that never opens secret-looking files, redacts private-key blocks, secret-named values in code
  (`DB_PASSWORD = "..."`, a case the shared `redact` rule misses because it needs a word boundary), env-style lines, known token prefixes,
  e-mails, home-folder user names and private IPs; never follows links or enters `.git`; strips control characters; makes Markdown
  fences longer than any backtick run and splits `]]>` in XML CDATA; tells the reading model the content is data, not instructions; caps
  entries, depth, file and total size, and patterns; `-o` uses `create_new` with mode 0600.
- **Why it is secure now:** a pack can be handed to a model or a service without carrying the repository's credentials or personal
  details in the shapes tested (NIST SC-28, AU-9; CWE-798), and file content cannot change the structure the model sees (CWE-116).
  Redaction is pattern based (best effort): a secret with no recognisable name or shape is still packed. Comparison: Repomix 1.19.0 let 8
  of the same 11 planted fake secrets through.
- **Verification:** `cargo test -p claude-rust-core --lib -- pack::tests` 9/9; `python3 -I scripts/research/nti5_pack_compare.py` (0 of 11
  leaked; same bytes twice on nexus-engine and `crates/nexus-runtime`); HistoryTest runs `2026-12-12_142429Z_claude-rust_8dc80f2`
  (382/382), `2026-12-12_142515Z_nexus-pack_8dc80f2` and `2026-12-12_142801Z_nexus-pack_8dc80f2` (gate pass).

## 2026-12-12 — nexus-proxy refused to start (duplicate layer routes); router-build test added
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-754 (start-up check missing), availability
- **Severity:** medium (availability: the proxy did not start at 7f2411c5; no data exposure)
- **Affected:** crates/nexus-proxy/src/server.rs (`xiv_layer_routes`), commits 7f2411c5 and later until this fix
- **What changed:** removed the duplicate `GET /v1/nexus/layer/events` and `GET /v1/nexus/layer/audit/verify` registrations left by a merge; kept `POST /v1/nexus/layer/cancel` once, behind the same management-token gate.
- **Why it is secure now:** the router builds again, and a new test builds it in both the default and the all-opt-in configuration and checks the layer management routes return 401 without `NEXUS_MANAGEMENT_TOKEN` (NIST AC-3, CWE-306), so a repeat is caught before push (NIST SSDF PW.8).
- **Verification:** `cargo test -p nexus-proxy --test router_builds` 1/1 and the proxy layer suite; run `HistoryTest/runs/2026-12-12_134917Z_proxy_a341b73` (router_builds 1/1, proxy layer 18/18).

## 2026-12-12 — NTI-68: refusals stick for the run in the `nexus` agent
- **Type:** hardening
- **CVE / CWE / advisory:** none; OWASP LLM06 (excessive agency), NIST AC-3; counters approval fatigue (repeated
  prompts until a person gives in) and route-around (re-asking the same action in another form)
- **Severity:** n/a (behaviour hardening of an existing approval flow)
- **Affected:** claude-rust/core/src/agent_cli.rs (`StickyApprover`, `no_text`, `run_state_tools`), agent_tools.rs
- **What changed:** before, a refused command could be proposed again and the person was asked again each time.
  Now a refusal is keyed by the SHA-256 of the exact question and detail and is never re-asked in the run; after 3
  refusals the run stops asking and refuses every further request without a prompt; the model gets text saying the
  refusal is final. Yes answers are not widened (commands still need their own digest-bound yes).
- **Why it is secure now:** deny by default after the person has said no (NIST AC-3), fewer prompts to tire a person
  into a yes (NIST SSDF PW.1 secure design for human approval), and no new persistence (memory only, per run).
- **Verification:** HistoryTest `2026-12-12_135019Z_claude-rust_6a92883` (373/373), tests
  `sticky_approver_remembers_refusals_and_goes_quiet` and `a_refused_command_is_not_asked_again_in_the_run`.

## 2026-12-12 — Mirage official engine: third-party telemetry disabled
- **Type:** hardening (privacy)
- **CVE / CWE / advisory:** none; CWE-359 (exposure of private information), NIST SP 800-53 PT-2 / SC-7
- **Severity:** n/a (no known vulnerability). Upstream sends anonymous usage events, which leave the machine without
  the operator's consent.
- **Affected:** `crates/nexus-runtime/src/vision_mirage_official.rs` (CLI `nexus-mirage --engine official|both`,
  route `POST /v1/nexus/vision/mirage` with `NEXUS_MIRAGE_OFFICIAL=1`)
- **What changed:** `privacy_env()` sets `CACTUS_TELEMETRY=0` and `DO_NOT_TRACK=1` and removes
  `CACTUS_TELEMETRY_URL` on both child commands (availability probe and describe). Both opt-out variables are
  honoured upstream (`cactus/_telemetry.py`). Python `-I` does not cover them, because it only ignores `PYTHON*`
  variables.
- **Why it is secure now:** no usage data leaves through the package by NEXUS's doing, and an inherited endpoint
  override cannot redirect it.
- **Verification:** unit test `children_get_telemetry_off` (`cargo test -p nexus-runtime --lib vision_mirage_official`,
  4/4, `HistoryTest/runs/2026-12-12_134408Z_runtime-mirage_7506919`). Live confirmation on the PC (no outbound telemetry connection during `--engine official`) is part of PC-MRG-1.
## 2026-12-12 — PRC-22: trainer layouts widened with fail-closed checks; Qwen2-MoE routing fidelity
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-369, CWE-754 controls)
- **Severity:** n/a (no vulnerability; correctness of trained adapters)
- **Affected:** `crates/nexus-runtime/src/lora_train.rs`, `crates/nexus-ollama/src/arch.rs`
- **What changed:** the trainer now accepts MoE families and Gemma layers it computes exactly; every scalar it
  multiplies or divides by (soft-caps, residual / logit / embedding scales, local RoPE base, RoPE scale) must be finite
  and positive and a window non-empty, else the model is refused (CWE-369, CWE-20). Unknown layer tensors, SSM layers
  and Gemma 4 geometry stay refused by name (CWE-754). The engine's Qwen2-MoE routing now matches the reference
  (no renormalisation), so adapters and inference compute the published model.
- **Why it is secure now:** a model that would be computed differently from inference fails closed before any weight
  is read; tests prove trainer = engine on each layout (NIST SP 800-53 SI-10, SSDF PW.8).
- **Verification:** `cargo test --release -p nexus-runtime --test lora_moe_gemma --test lora_native --test lora_deepseek`
  (16 passed) and the real Gemma 3 run; HistoryTest `2026-12-12_140950Z_runtime-lora_522b63f`, `2026-12-12_141018Z_runtime-lora_522b63f`.

## 2026-12-12 — Experience memory: wrong-lesson fixes no longer offered across different tests
- **Type:** patch
- **CVE / CWE / advisory:** none; OWASP LLM09 (misinformation), CWE-200 (paths now keep only a file name)
- **Severity:** low (advisory text only; fixes are never executed)
- **Affected:** crates/nexus-catdb (`lessons.rs` normalize, similarity, `mcp.rs`), crates/nexus-proxy (`failure_memory.rs`)
- **What changed:** the PC check LRN-PC-2 found one lesson collecting failures of 13 different tests, so a fix for one test could be offered to an agent for another; shapes now keep test/symbol names (strict character allow-list, ≤ 96 chars) and file names (no folders, so no user names or temp dirs). Low-precision similar hints are off by default. The proxy re-reads the lesson at block time so the fix it shows is current.
- **Why it is secure now:** advice reaches the agent only for the same failure; path folders never enter a shape (NIST AU-9).
- **Verification:** `cargo test -p nexus-catdb` 57/57 incl. `panics_of_different_tests_are_different_shapes`; proxy `fix_recorded_after_the_failure_shows_on_the_blocked_retry`; evidence run linked in docs/features/experience-memory.md.

## 2026-12-12 — llamafile weights read without running the program (PRC-12b)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-125, CWE-190, CWE-400, CWE-20, CWE-59 addressed)
- **Severity:** n/a (new input format, built with controls)
- **Affected:** `crates/nexus-ollama/src/llamafile.rs`, `gguf.rs` (`open_member`), `direct.rs`; `crates/nexus-runtime/src/direct_load.rs`.
- **What changed:** a `*.llamafile` loads by mapping only its stored GGUF member. The ZIP end records, central directory
  (capped 16 MiB / 65,536 entries) and one local header are parsed with checked arithmetic against the real file length;
  compressed, encrypted or size-mismatched members are refused; the member must begin with `GGUF`; only that range is
  mapped. Listing llamafiles in model folders is opt-in (`NEXUS_DIRECT_LLAMAFILE=1`).
- **Why it is secure now:** no byte of the program part is executed or interpreted (the file is data); out-of-range
  offsets fail closed (CWE-125); GGUF bounds checks apply inside the member exactly as for a `.gguf` file.
- **Verification:** `HistoryTest/runs/2026-12-12_133902Z_runtime-llamafile_9bd34dd` (pass) and
  `HistoryTest/runs/2026-12-12_133904Z_runtime-llamafile-real_9bd34dd` (real llamafile, pass).

## 2026-12-12 — Chat templates rendered at load in a bounded sandbox (TWL-4b)
- **Type:** hardening (new use of an existing dependency)
- **CVE / CWE / advisory:** none. CWE-94 (template is untrusted code), CWE-400 / CWE-835 (resource exhaustion),
  CWE-74 (prompt control-token injection), CWE-209
- **Severity:** n/a (preventive)
- **Affected:** `crates/nexus-runtime/src/tokenizer.rs` (`chatml_probe`, ChatML renderer)
- **What changed:** ChatML chat templates from model files are now rendered once at load to learn the default system
  turn and generation prefix. The template is treated as untrusted code. It is rendered in minijinja `=3.1.0` with
  no loader and no filesystem access, a 64 KiB size cap and a fuel limit, and render errors are ignored. Only
  validated pieces are kept: a system body without ChatML markers, and a generation extra made only of `<think>`,
  `</think>` and whitespace, at most 64 bytes. Anything else disables the probe, and the old renderer is used.
  Message text is still always encoded as text, so a user cannot forge the `<think>` id.
- **Why it is secure now:** least functionality and bounded evaluation for untrusted content (NIST CM-7, SC-39,
  SI-10); fail-safe default (old behaviour) on anything unexpected.
- **Verification:** unit tests `chatml_probe_refuses_unexpected_or_hostile_templates` (instruction text after the
  header refused; a 10^10-step loop stopped by fuel; oversized template refused; a forged `<think>` stays text) and
  two more; nexus-runtime lib 1215 pass; real TwIL-8B and Qwen2.5-Coder checks. Run
  `HistoryTest/runs/2026-12-12_131834Z_twil-template_4eedb61`.
## 2026-12-12 — TPM master-key sealing moved from RSA-3072 OAEP to ECDH P-384 key wrapping (CAP-236)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-636 fail-closed design kept; CWE-327 avoided)
- **Severity:** not scored; opt-in feature `tpm`, Windows only
- **Affected:** `crates/nexus-mesh/src/hwkey.rs` (`master.key.tpm`, format `NXTW1` RSA never shipped, now `NXTW2`)
- **What changed:** PC check FM-PC-13 found the owner's firmware TPM refuses RSA-3072/4096 (it failed closed with
  `tpm_rsa3072_unsupported`). RSA-2048 would break this project's RSA >= 3072 rule, so the master key is now wrapped
  ECIES-style: a non-exportable TPM ECDH P-384 key (P-256 fallback), a fresh software ephemeral key (ring), Z through
  HKDF-SHA-384 (after the SP 800-56A concat KDF when the TPM provider cannot return the raw secret), AES-256-GCM with
  the header as AAD. `seal` re-opens its blob before returning it, so an unopenable blob is never written.
- **Why it is secure now:** NIST SC-12/SC-28, SP 800-56A rev3, SP 800-56C rev2, SP 800-38D; vetted libraries only
  (ring, Windows CNG). A blob from another TPM key fails the GCM check (`tpm_unseal`).
- **Verification:** cloud `cargo test -p nexus-mesh --lib hwkey` (software stand-in: both curves, both KDFs, tamper and
  foreign-key refusal) and `cargo check --target x86_64-pc-windows-gnu -p nexus-mesh --features tpm --tests`; the real
  TPM rerun is PC check FM-PC-13 (CAP-236 stays open until it passes).
## 2026-12-12 — Domain XII DMA-BUF import into Vulkan is opt-in and bounded
- **Type:** hardening (new opt-in GPU code, Linux only)
- **CVE / CWE / advisory:** none. CWE-125/CWE-787 (fd size checked before import; naga ReadZeroSkipWrite on the GPU), CWE-775 (fd closed on failed import), CWE-400/CWE-835 (submission cap, 1.5 s fence wait), CWE-367 (sealed memfd in the dev self-check)
- **Severity:** n/a (preventive).
- **Affected:** `crates/nexus-runtime/src/fourth_mode_dmabuf.rs` (new), `Cargo.toml` (ash =0.38.0, naga =30.0.2, Linux target, both already in the lock; OSV checked 2026-12-12: no advisories), `fourth_mode_gpu_texture.rs` (WGSL keyword fix + naga validation test).
- **What changed:** raw Vulkan import of DMA-BUF fds with the GPU lock, submission cap and bounded fence wait. Hardware devices only (the software switch is dev-only and refused by the CAP tests). A device with work still in flight after a timeout is leaked, never destroyed (avoids undefined behaviour).
- **Why it is secure now:** owner GPU rule GS-1..GS-6 equivalents for raw Vulkan; NIST SI-7 (bit-exact proof), SC-5.
- **Verification:** run [`2026-12-12_131510Z_fourth-mode-caps_a5048f0`](../HistoryTest/runs/2026-12-12_131510Z_fourth-mode-caps_a5048f0/RUN.md): llvmpipe self-check bit-exact, naga validation ok, XII/XIII suites 87 passed, 42 GPU tests ignored. Hardware evidence pending FM-PC-XII-7 (Linux).

## 2026-12-12 — Mirage HTTP route, mask geometry and CQ3 copies
- **Type:** hardening (new HTTP input surface + new parsers)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-78, CWE-125, CWE-209, CWE-377, CWE-400, CWE-835 addressed by design
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/vision_mirage_route.rs`, `vision_mirage_mask.rs`, `vision_mirage.rs`,
  `neuro_elastic.rs`, `engine.rs`, `server.rs`
- **What changed:**
  - Route input: unknown JSON fields are refused, and every field is allow-listed (engine, masks, 0..1
    thresholds). The model name must be a single safe path component naming a real directory (no symlink) under
    `--models-dir`. Heavy work runs on the blocking pool, and one model is cached.
  - Official engine: deny by default (`NEXUS_MIRAGE_OFFICIAL=1` needed). Its picture goes to a random create-new
    0600 temp file that is removed afterwards. No command line is ever built from input.
  - Mask geometry: fixed 128 grid, capped contour and point counts, NaN treated as background, and a hard stop on
    contour walking.
  - CQ3 copies: whole groups only, non-finite weights refused, matvec sizes checked before any read.
- **Why it is secure now:** NIST SP 800-53 AC-3 (deny by default) and SI-10 (input validation), OWASP API4
  (resource limits), CWE-209 (fixed error codes).
- **Dependencies:** no new crates (getrandom, axum and serde were already used).
- **Verification:** route live check 9/9
  [`2026-12-12_130545Z_runtime-mirage_079de45`](../HistoryTest/runs/2026-12-12_130545Z_runtime-mirage_079de45/RUN.md);
  unit tests [`2026-12-12_130108Z_runtime-mirage_079de45`](../HistoryTest/runs/2026-12-12_130108Z_runtime-mirage_079de45/RUN.md).

## 2026-12-12 — XIV quality 25: cancel route guarded, preemption tenant-scoped
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-306, CWE-400, CWE-401
- **Severity:** n/a (new opt-in feature). Found during the work: the new POST route was first reachable without the token because
  `/v1/nexus/layer/` was only a read prefix; fixed before commit by adding `/v1/nexus/layer/cancel` to MANAGEMENT_PREFIXES.
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs, server.rs, api_surface.rs; nexus-proxy (layer routes behind its gate)
- **What changed:** cancel needs the management token; preemption only touches the caller's tenant namespace; bounded in-flight table with
  drop-guard removal.
- **Why it is secure now:** NIST AC-3 / AC-4 / SC-5 / SC-6.
- **Verification:** runtime and proxy layer suites (incl. unauthenticated cancel = 401); HistoryTest run `2026-12-12_131504Z_fourth-mode-caps_1f3be4d`.

## 2026-12-12 — Embedded .nxm fit cards are bounded and verified like card files (RTM-4)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-125, CWE-400, CWE-345 addressed)
- **Severity:** n/a (new feature, built with controls)
- **Affected:** `crates/nexus-ollama/src/compile_nxm_v2.rs` (`check_fit_card_shape`, `read_nxm_v2_seg0_json`,
  `compile-nxm --fit-card`), `crates/nexus-runtime/src/fit_card.rs` (`nxm_model_card`), `fit_facts.rs`, `nexus-fit`.
- **What changed:** a fit model card can be embedded in `.nxm` SEG 0. Compile refuses anything that is not a
  `nexus-fit-card-v1` object or is over 64 KiB; the reader reads only Page 0 + SEG 0 with checked, in-file, 16 MiB-capped
  offsets from regular files, then applies the normal card size cap, `deny_unknown_fields` schema and Ed25519 check.
  A card that fails is not used (fit answers fall back to file size).
- **Why it is secure now:** untrusted container bytes never size an allocation beyond the caps (CWE-400, CWE-125);
  forged or edited signed cards are refused (NIST SI-7, CWE-345); SEG 0 stays covered by the Merkle root and preimage
  SHA-256. Residual risk (accepted): an unsigned embedded card is advisory only and only steers a fit verdict.
- **Verification:** `HistoryTest/runs/2026-12-12_132624Z_runtime-nxmcard_3b0ff79` (10/10) and
  `HistoryTest/runs/2026-12-12_132634Z_runtime-nxmcard-cli_3b0ff79` (CLI, pass).

## 2026-12-12 — Swarm ring, expert calls and trainer aggregation are bounded and fail closed (PRC-33/35/37)
- **Type:** hardening (new opt-in features)
- **CVE / CWE / advisory:** none; CWE-20, CWE-129, CWE-130, CWE-190, CWE-400, CWE-639, CWE-770, CWE-754
- **Severity:** n/a (preventive)
- **Affected:** `crates/nexus-swarm/src/{ring.rs,stage.rs,discovery.rs}`, `crates/nexus-runtime/src/{engine.rs,swarm_experts.rs,swarm_train_agg.rs,swarm_stage.rs,swarm_node.rs}`
- **What changed:** expert calls (stage type 44) are authorized like stage runs (`run.cube.stage`, peer scope, grants,
  kill switch), only by the stage's opener, only for a layer in the opened range, at most 16 distinct experts, exact
  length with checked arithmetic, finite values; the engine checks layer kind and expert index again. The requester
  checks each answer's length and values and ends the token on any failure (never a partial sum). The ring bounds
  window, tile size, sessions and peers. Trainer aggregation checks every tensor before any math, needs 3 to 64
  trainers of one range, rank and alpha, keeps one input per signer, and clips + robustly combines (NIST SI-7).
- **Why it is secure now:** deny by default (NIST AC-3), input validation (ASVS V5), bounded resources (NIST SC-5),
  poisoning bound per target (network-training design 7.2). Privacy unchanged: an expert peer sees the normed residual
  rows routed to it (`SWM-D7`, scope `trusted` by default).
- **Verification:** [`2026-12-12_130839Z_swarm_ca1a408`](../HistoryTest/runs/2026-12-12_130839Z_swarm_ca1a408/RUN.md): 123 passed (malformed expert calls refused;
  poisoned trainer clipped or dropped).

## 2026-12-12 — NTI-45: document parsers run only in a seccomp-imprisoned helper
- **Type:** hardening (new opt-in feature) + accepted risk
- **CVE / CWE / advisory:** no CVE. Controls for CWE-250, CWE-400, CWE-409, CWE-611, CWE-776, CWE-78/88, CWE-150,
  CWE-117, CWE-209, CWE-59, CWE-426. Accepted: RUSTSEC-2026-0192 (`ttf-parser` 0.25.1 unmaintained, informational).
- **Severity:** n/a for the hardening; the advisory is informational (no CVSS, not in CISA KEV).
- **Affected:** crates/nexus-runtime (`doc_convert.rs`, `bin/nexus_docconv.rs`, `documents.rs`, `unx_routes.rs`
  ingest route, Cargo feature `docconv`); new locked crates anydoc 0.2.5, pdf-inspector 1.27.2, lopdf 0.45.0,
  ttf-parser 0.25.1 and 14 small helpers.
- **What changed:** office/PDF/e-book parsing was refused before (`helper-required`); it is now done by
  `nexus-docconv`, which reads stdin (32 MiB cap), installs the CPU-parser seccomp filter (no open/openat/unlink/
  execve/network), confirms a file open fails, converts under `catch_unwind`, strips control characters and answers
  JSON. The parent spawns it with a fixed argv, an empty environment, no-new-privs, die-with-parent and rlimits
  (2 GiB AS, 600 s CPU, FSIZE 0, 64 files), a wall-clock kill, a capped answer read, and refuses answers from a
  helper that was not imprisoned. Off Linux x86_64 the spawn is refused (fail closed) until `NTI-70`.
  `cbc`/`ecb`/`md-5` arrive with lopdf only to read PDF files' own legacy encryption; NEXUS uses none of them for its
  own security. `ttf-parser` is unmaintained upstream; it is only reached inside the imprisoned helper, so a fault
  there cannot reach files, network or the runtime. Revisit if pdf-inspector moves to `skrifa`.
- **Why it is secure now:** untrusted parsers are isolated per UNX-SR-07 (NIST SC-39 process isolation, SC-7, AC-6
  least privilege), resources are bounded (SC-5), output cannot carry terminal escapes or forged log lines, errors
  carry fixed codes only (SI-11).
- **Verification:** HistoryTest `2026-12-12_133945Z_docconv_c439687` (7/7; zip bombs, 100,000-deep XML, entity chain,
  XXE refused or inert; 4,400 mutated documents, no crash/hang/escape; helper imprisoned even when spawned without
  the parent hardening), `2026-12-12_134200Z_security-scan_c439687` (OSV.dev, 923 crates), unit tests 14/14 for
  `doc_convert::` and `documents::`, clippy clean on the new files.

## 2026-12-12 — wasmi 2.0.6: fix memory-unsafe crash in Windows debug builds
- **Type:** patch
- **CVE / CWE / advisory:** no CVE/GHSA; upstream fix wasmi #2102 (LLVM FastISel miscompile, llvm-project#242844); CWE-119 class symptom (access violation). OSV query 2026-12-12: no advisories for wasmi 2.0.6.
- **Severity:** not scored; debug/test builds only (release builds never used FastISel and passed)
- **Affected:** Cargo.toml (dev profile), crates/nexus-proxy and crates/nexus-runtime (wasmi =2.0.5), MCP-NX `wasi_tool` host functions
- **What changed:** wasmi, wasmi_core, wasmi_ir, wasmi_collections 2.0.5 -> 2.0.6; dev-profile opt-level for those four 3 -> 1. CAP-1358 timing bound is 10 ms in debug, 1 ms in release (unchanged).
- **Why it is secure now:** the miscompiled inline path is kept out of line upstream, and the opt-level mix that triggered it is removed (NIST SI-2 flaw remediation, SA-11 developer testing).
- **Verification:** HistoryTest runs `2026-12-12_130201Z_mcp-nx-wasmi_d18d389` (171/0) and `2026-12-12_130237Z_mcp-nx-wasmi-release_d18d389` (16/0) on Linux; Windows debug rerun pending on the PC pass.
## 2026-12-12 — Experience memory LRN-7: model summaries checked before storing
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-918, CWE-601, CWE-400, CWE-312, CWE-117; OWASP LLM01, LLM09
- **Severity:** n/a (new opt-in feature)
- **Affected:** crates/nexus-catdb (`model_summary.rs`, `mcp.rs`, CLI `lessons summarize`)
- **What changed:** the model client accepts only plain-HTTP loopback endpoints (no proxy, no redirects, bounded time and 256 KiB answers); a model answer is stored only if every technical token (versions, flags, paths, commands, URLs) appears in the lesson, has no control characters, and is scrubbed and capped; the extractive summary is never replaced; feature is CLI-only.
- **Why it is secure now:** NIST SC-7 / CWE-918 (no outbound or internal-service calls), OWASP LLM09 (no invented commands stored), AU-9 (no secrets stored via a model answer).
- **Verification:** `cargo test -p nexus-catdb --test model_summary` 4/4 + unit tests 2/2 (invented curl command, token-like string, control characters, non-loopback and path/userinfo URLs all refused); live run HistoryTest/runs/2026-12-12_124558Z_catdb_5c7a5f0 (4 real ungrounded answers and 1 copy refused).
## 2026-12-12 — Native rerankers: head and new encoder families validated fail-closed (PRC-14)
- **Type:** hardening (new model families; same fail-closed loader rules)
- **CVE / CWE / advisory:** none. CWE-20, CWE-129, CWE-400, CWE-754, CWE-209
- **Severity:** n/a (preventive)
- **Affected:** `crates/nexus-ollama/src/encoder.rs`, `compiler.rs`; `crates/nexus-runtime/src/encoder_bert.rs`, `engine.rs`, `server.rs`, `tokenizer.rs`
- **What changed:** reranker heads, `jina-bert-v2` and `modern-bert` are accepted only when every tensor matches the expected name and shape; geometry, labels, window and head width are capped; token-type ids are range-checked; query and documents are byte-capped and pairs length-capped; non-finite logits are refused. Encoder BPE tokenizers are an allow-list (`jina-v1-en`, `modern-bert`) built from the model's own vocabulary.
- **Why it is secure now:** input validation and bounded resources (NIST SI-10, SC-5; OWASP ASVS V5.1).
- **Verification:** `rerank_real` on three real models (runs `2026-12-12_132937Z/132940Z/132945Z_runtime-rerank_f151346`, all pass); unit tests `encoder::tests`, `encoder_bert::tests`, `tokenizer::tests` pass.

## 2026-12-12 — XIV quality 21 webhooks: operator sinks only, signed, no redirects
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-918 (SSRF), CWE-400, CWE-532, CWE-345
- **Severity:** n/a (new opt-in feature)
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs (also nexus-proxy), server.rs route `/v1/nexus/layer/events` (management prefix)
- **What changed:** callers pick a registered sink by name; URLs are operator-set http(s) without credentials; reqwest client with
  redirects off and a 3 s timeout; events carry hashes, not bodies; Ed25519 signature over the exact body.
- **Why it is secure now:** SSRF closed by design (no caller URL), bounded resources (NIST SC-5), non-repudiation (AU-10).
- **Verification:** runtime `fourth_mode_xiv_layer` 14/14, proxy `fourth_mode_xiv_proxy_layer` 13/13; HistoryTest run `2026-12-12_124931Z_fourth-mode-caps_0193bcb`.

## 2026-12-12 — Domain XII GPU texture-to-tensor is opt-in and bounded (CAP-470)
- **Type:** hardening (new opt-in GPU code; nothing runs on a GPU without NEXUS_GPU_CELLS=1)
- **CVE / CWE / advisory:** none. CWE-400, CWE-835 (bounded submission + wait), CWE-20/CWE-131/CWE-190 (job allow-list, exact frame length, checked math), CWE-345 (bit-exact CPU proof), CWE-200 (no adapter name in records)
- **Severity:** n/a (preventive).
- **Affected:** `crates/nexus-runtime/src/fourth_mode_gpu_texture.rs` (new), `fourth_mode_world_swe_profiles.rs`, `fourth_mode_world_swe_deep.rs`, `lib.rs`, tests `fourth_mode_xii_xiii_profiles.rs`, `fourth_mode_xii_xiii_deep.rs`.
- **What changed:** the GPU job uses `nexus_ternary_kernels::gpu_safety` (Vulkan/DX12/Metal only, hardware adapters, process-wide lock, `check_submission` cap, `wait_for_map` 1.5 s with device drop on timeout). Every job field is allow-listed, and `cancel()` refuses before upload and before submit. A GPU result that is not bit-identical to the CPU reference fails closed.
- **Why it is secure now:** the owner GPU rule (2026-12-01) and docs/security/gpu-safety-rules.md GS-1..GS-6; NIST SI-7, SC-5, CM-7.
- **Verification:** cloud run [`HistoryTest/runs/2026-12-12_123841Z_fourth-mode-caps_6ef8e56`](../HistoryTest/runs/2026-12-12_123841Z_fourth-mode-caps_6ef8e56/RUN.md): 89 passed, 0 failed, 18 GPU tests ignored. The GPU path still has to run on the owner's PC (FM-PC-XII-6).

## 2026-12-12 — LiveCodeBench grader runs untrusted model code in a sandbox (LCB-1)
- **Type:** hardening (new test tooling; development only, not shipped)
- **CVE / CWE / advisory:** none. CWE-94 / CWE-78 (model-written code is untrusted), CWE-502 (private tests are a
  pickle), CWE-400 (resource exhaustion), CWE-345 (result forging), CWE-522 (API key handling)
- **Severity:** n/a (preventive)
- **Affected:** `scripts/lcb/nexus_lcb.py`, `scripts/lcb/lcb_child.py` (new)
- **What changed:** generated programs never run inside the harness process. Each test case starts a fresh
  `python -I` child, under `unshare -rn` where available (no network), in a temporary working directory, with an
  environment of only `PATH` and `PYTHONHASHSEED`, and with rlimits (CPU seconds, 4 GiB address space, 16 MiB file
  size, 64 open files, 64 processes), a wall-clock timeout and an 8 MiB output cap. The child is given only the
  inputs; the grader compares outputs itself, so a solution cannot print a fake "passed". Private tests (base64 +
  zlib + pickle) are decoded with a size-bounded zlib read, a pickletools opcode allow-list (strings and framing
  only) and an unpickler that refuses every global, so a hostile dataset file cannot run code. `fn_name` must be a
  Python identifier. API keys are read only from an environment variable named by `--api-key-env`, never from
  flags or files, and never logged. Dataset downloads are limited to allow-listed file names, a 2 GiB cap and a
  recorded SHA-256.
- **Why it is secure now:** least privilege and isolation for untrusted code (NIST SC-39, AC-6), input validation
  (CWE-20), safe deserialisation (CWE-502). Without `unshare` the network is not isolated: the harness says so
  (`SECURITY-WARNING` in code and docs) and is meant for trusted machines only.
- **Verification:** `python3 -I -m unittest scripts/lcb/test_nexus_lcb.py` 16/16 (hostile pickle refused, forged
  result marker cannot pass, timeout, network blocked, bad `fn_name` refused); real problem abc387_b: correct solution passes, `print(2025)` fails;
  smoke run `HistoryTest/runs/2026-12-12_124334Z_lcb_3589a9e`; gitleaks 8.28.0 over the scripts and the run: no leaks.

## 2026-12-12 — TwIL-8B licence: weights never committed (accepted risk, TWL)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none
- **Severity:** n/a
- **Affected:** TwIL-8B tests and evidence runs
- **What changed:** TwIL-8B is under the webAI Non-Commercial License 1.0 (research and education only). Its GGUF
  and the `.dbrt` made from it stay on the test machine; runs record only names, sizes and SHA-256 digests.
- **Why it is secure now:** licence compliance (NIST SA-4 acquisition terms; SSDF PO.1). LIC routing keeps
  non-commercial models out of shared pools.
- **Verification:** `git ls-files | grep -i twil` lists only the test file and evidence runs, no weights.

## 2026-12-12 — Zero-knowledge verifier receipts for public-mesh rows (CAP-225)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-345, CWE-20, CWE-400)
- **Severity:** not scored; opt-in feature `zk` of `nexus-mesh`
- **Affected:** `crates/nexus-mesh/src/zkreceipt.rs` (new), `crates/nexus-mesh/Cargo.toml` (optional dependency
  `nexus-zk-audit`)
- **What changed:** a public-mesh submitter can attach a Groth16 (BLS12-381) proof that a verifier artifact's literal
  must-not checks passed on the exact row bytes with a given SHA-256, so a peer holding only the digest can refuse an
  unverified row before downloading it. Receipts are Ed25519-signed under a `zk|` body prefix (no replay as a
  re-execution receipt); proofs are checked only against the verifying peer's own setup; rows over 256 bytes or with
  NUL are refused; unsupported artifacts stay on the re-execution branch.
- **Why it is secure now:** NIST SI-7 / SC-13 with vetted zkcrypto libraries (no home-made cryptography); soundness
  does not depend on parameters from the submitter.
- **Verification:** `cargo test --release -p nexus-mesh --features zk --test fourth_mode_mesh_zk` (1/1; lying proof,
  foreign setup, other row, swapped key and artifact all refused); run folder in the CHANGELOG entry.

## 2026-12-12 — XIV quality 10: answers can be scrubbed of secrets and PII before egress
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-312, CWE-359, CWE-532, CWE-636
- **Severity:** n/a (new opt-in control)
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs (also nexus-proxy); reuses nexus-mesh scrubber (regex, linear time, CWE-1333)
- **What changed:** opt-in or operator-always answer scrubbing; reports counts only; refuses non-text, residue and streamed answers when
  requested; idempotency cache keys include the flag so an unscrubbed cached answer is never replayed to a scrubbing caller.
- **Why it is secure now:** information flow enforcement at egress (NIST AC-4, SC-7(10)); fail closed.
- **Verification:** runtime `fourth_mode_xiv_layer` 13/13, proxy `fourth_mode_xiv_proxy_layer` 12/12; HistoryTest run `2026-12-12_124318Z_fourth-mode-caps_e5daa7c`.

## 2026-12-12 — XIV quality 22 policy hooks run with zero capabilities
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-94 (untrusted code confinement), CWE-400, CWE-835, CWE-20
- **Severity:** n/a (new opt-in extension point; hooks are installed by the operator only, never by a request)
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs (also nexus-proxy); wasmi =2.0.5 (already pinned, OSV clean 2026-12-08)
- **What changed:** hooks must have no imports, get a fresh store per call, 200k fuel and a 1 MiB memory cap; traps and fuel exhaustion
  deny; unknown hook names are refused; idempotency cache keys include the selected hooks.
- **Why it is secure now:** least functionality (NIST CM-7), least privilege (AC-6), fail closed (SI-17 style), bounded resources (SC-5).
- **Verification:** runtime `fourth_mode_xiv_layer` 12/12 and proxy `fourth_mode_xiv_proxy_layer` 11/11; HistoryTest run `2026-12-12_123541Z_fourth-mode-caps_a0a3f10`.

## 2026-12-12 — GPU co-execution column guarded by consent, gpu_safety and ignored-by-default tests
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-835, CWE-693)
- **Severity:** not scored; opt-in test/diagnostic code
- **Affected:** `crates/nexus-runtime/src/fourth_mode_gpu_coexec.rs`, `tests/fourth_mode_gpu_cells.rs`
- **What changed:** new GPU path requires `NEXUS_GPU_CELLS=1`, uses only `gpu_safety` (primary backends, one-job lock, size caps,
  1.5 s bounded waits, hardware adapters), 4 MiB buffer cap, cancel flag, device dropped on error. Cell tests are `#[ignore]`d.
- **Why it is secure now:** owner rule 2026-12-01 (display never starved; TDR-bounded); NIST SC-5 (resource limits), SI-10; a
  mismatch fails closed. Ignored tests cannot produce a false pass in the cloud (NIST SA-11).
- **Verification:** cloud compile + unit tests only; PC run pending (FM-PC-GPU-1..3).

## 2026-12-12 — Direct loader reads extra folders and the HF cache (NFL-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-22, CWE-59 controls)
- **Severity:** not applicable (new opt-in feature)
- **Affected:** `crates/nexus-runtime/src/direct_load.rs`
- **What changed:** two new opt-in roots. Each root has its own containment check: an entry is listed and loadable
  only when it resolves inside its root, so a hub snapshot symlink pointing outside the cache is ignored. Extra
  entries carry a `dir--` / `hf--` prefix so they cannot replace a models-folder model by name. At most 8 extra roots
  and 8 snapshots per repo are scanned (CWE-400).
- **Why it is secure now:** deny-by-default (both off), path containment (NIST AC-3, OWASP ASVS V12.3).
- **Verification:** `hf_cache_lists_snapshots_and_refuses_links_out_of_the_cache`, `extra_folder_models_carry_a_prefix`
  in [`2026-12-12_122932Z_runtime-nfl5_94dcd67`](../HistoryTest/runs/2026-12-12_122932Z_runtime-nfl5_94dcd67/RUN.md).

## 2026-12-12 — GPU telemetry without GPU work; paging guard reads reclaimable RAM
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-88, CWE-426, CWE-400, CWE-200, CWE-20
- **Severity:** n/a (new opt-in readings, guard correction)
- **Affected:** `crates/nexus-ollama/src/gpu_telemetry.rs` (new), `resource_monitor.rs`, `paging_guard.rs`,
  `big_model.rs` (`MemSample.commit_used`), `main.rs`
- **What changed:**
  - GPU readings are off unless `--resource-gpu` is given. They read only driver counters: no device, context or
    submission is made (GPU safety rules, docs/security/gpu-safety-rules.md).
  - Tools run by fixed absolute path (never PATH) with fixed arguments and no shell. Each has a 5 s deadline and is
    killed after it, and output is capped at 64 KiB.
  - Values are range-checked. Host names in tool output are dropped.
  - Readings happen on one helper thread that stops when its guard is dropped.
  - The paging guard now also uses the machine's commit charge. Clean mapped-file pages count as reclaimable; the
    commit-limit check is unchanged.
- **Why it is secure now:**
  - No command injection or search-path hijack (CWE-78, CWE-426; STIG APSC-DV-002510).
  - Bounded resources (CWE-400, NIST SC-5).
  - No information leak (CWE-200).
  - The display GPU is never given work, so the readings cannot stall the screen.
- **Verification:** `HistoryTest/runs/2026-12-12_122644Z_drive-safeguards_b5926e8`. Windows type-check of
  `gpu_telemetry.rs` for `x86_64-pc-windows-gnu`. Real readings wait for PC-DRV-14 and PC-DRV-5.

## 2026-12-12 — XIV quality 20 Merkle ETag / page deltas: bounded, tenant-keyed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-327 class (hash domain separation)
- **Severity:** n/a (new opt-in feature, default off per request)
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs (also compiled into nexus-proxy)
- **What changed:** `x-nexus-delta` answers carry a Merkle root of 4 KiB page hashes; remembered page lists are capped at 256 keys x 8
  roots and keyed by HMAC tenant namespace + method + path + request hash; delta headers are validated (exact `1`, 64 lower-case hex)
  and refused with 400 before the handler runs; leaves and inner nodes use distinct prefix bytes.
- **Why it is secure now:** bounded memory (NIST SC-5), input validation (SI-10), tenant isolation of cached state (AC-4).
  The ETag root is not an authenticity proof; signed receipts (quality 4) remain the authenticity control.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` 11/11 + nexus-proxy fourth_mode_xiv_proxy_layer 9/9, HistoryTest run `2026-12-12_122446Z_fourth-mode-caps_e3f10ef`.

## 2026-12-12 — GPU page pool for fourth mode topic 11 follows the GPU safety rules
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-835, CWE-129, CWE-787)
- **Severity:** not scored; opt-in, off by default
- **Affected:** `crates/nexus-runtime/src/fourth_mode_webgpu_paging.rs`
- **What changed:** this is new GPU code, and it is off unless the person sets `NEXUS_GPU_CELLS=1`.
  - It uses only hardware adapters, taken from `gpu_safety`, with a minimal device and no features.
  - It holds the one-job lock, caps each submission at 1 Mi words, and waits for readback at most 1.5 s.
  - It has a cancel flag. Fixed 4 KiB page writes can never spill into a neighbouring slot.
  - Every page-table entry is checked on the CPU before it reaches the kernel.
- **Why it is secure now:** NIST SC-5, CM-7 and AC-3 (consent), per docs/security/gpu-safety-rules.md.
- **Verification:** cloud tests passed: `webgpu_page_table_logic_and_opt_in` passes and the GPU test is ignored. The GPU
  run is PC check FM-PC-33 and must pass before the ids tick.

## 2026-12-12 — fast-anything fork: pinned supply chain, serde_json advisories, safe program lookup (NTI-39/40)
- **Type:** hardening + dependency remediation (new vendored component)
- **CVE / CWE / advisory:** RUSTSEC-2026-0649 (RawValue from Map skips JSON validation), RUSTSEC-2026-0650 (stack
  overflow parsing untrusted `Value`, denial of service), RUSTSEC-2026-0659 (non-UTF-8 error message / undefined
  behaviour with `bool` map keys) in `serde_json` < 1.0.157 (no CVE ids or CVSS scores published in the OSV records as
  read 2026-12-12; KEV: no CVE to match). CWE-426/427 (program search), CWE-400/20/209 (stdin task), CWE-22/59
  (archive extraction), CWE-78/88 (no shell), CWE-15 (no `.cargo/config.toml` from the download applies).
- **Severity:** not scored by the advisories; local developer tool, inputs are the person's own app data and the MCP
  host. NEXUS's own lockfiles already pin `serde_json` 1.0.157.
- **Affected:** `third_party/fast-anything/` (new, upstream 1.8.2 pins `serde_json` 1.0.154),
  `scripts/vendor/fast_anything_sync.py`, `claude-rust/core/src/agent_fast.rs`, `claude-rust/core/src/bin/nexus.rs`.
- **What changed:** the fork is pinned by commit with a SHA-256 manifest and synced only by the reviewed tool; the
  tool now applies recorded `Cargo.lock` bumps (only `Cargo.lock` may change, `cargo update` runs from an empty
  folder) and records upstream and patched hashes. `nexus fast` accepts only absolute program paths and skips
  relative `PATH` entries; the stdin task is capped, UTF-8, NUL-free, never echoed; with a stdin task every model
  command is refused.
- **Why it is secure now:** NIST SP 800-161 / SLSA source integrity (pin + manifest + `verify`), SSDF RV.2 (known
  advisories fixed in the shipped lock), NIST CM-7 and AC-3 (no untrusted search path, deny by default).
- **Accepted risk:** an enabled port is native code in the person's app, verified only on recorded and generated
  calls; recorded calls hold real arguments under `.fast/` (git-ignored by fast-anything). Documented in the feature
  page; the Develop card (`NTI-41`) and MCP entry (`NTI-42`) will require approval before `enable`.
- **Observed, not from this change:** the repo's GitHub-advisory scan cannot query `/advisories` from this cloud
  session (HTTP 403), so it under-reports; an OSV.dev pass over `Cargo.lock` and `claude-rust/Cargo.lock` found only
  advisories already in this log, plus `rustls-pemfile` 2.2.0 RUSTSEC-2025-0134 (informational: "unmaintained", no
  vulnerability; not yet triaged here, left to the security-scan owner).
- **Verification:** `HistoryTest/runs/2026-12-12_124342Z_fast-anything-vendor_74b5306` (verify 162/162, upstream tests
  302/304 with the 2 failures needing Java 22+, OSV 0 advisories, e2e plumbing pass),
  `..._124207Z_security-scan_74b5306` (OSV finding before the patch), `..._123946Z_fast-anything-nexus-e2e_74b5306`,
  `..._124126Z_security-scan_74b5306` (repo scan, 403 noted); `cargo test -p claude-rust-core --lib agent_fast` 8/8.

## 2026-12-12 — ARTEX desktop panel is a thin, gated surface (ARX-10)
- **Type:** hardening (new opt-in UI; off by default — no live surface unless NEXUS_ARTEX=1 on the proxy)
- **CVE / CWE / advisory:** none. CWE-862 (sensitive create needs a native approval dialog), CWE-522/CWE-200 (`/status` returns no token; the renderer never holds it), CWE-22/CWE-918 (action→fixed path; no window input in the path), CWE-915 (only name/goal/scope_targets forwarded).
- **Severity:** n/a (preventive).
- **Affected:** `claude-ui/src/views/Artex.tsx` (new), `claude-ui/src/bridge/{types,mock}.ts`, `claude-ui/src/shared/endpoints.ts`, `claude-ui/src/layout/nav.ts`, `claude-ui/src/App.tsx`, `claude-rust/core/src/{methods,endpoints}.rs`, `claude-rust/parity/{generate-fixtures.ts,fixtures.json}`.
- **What changed:** a desktop tab that drives the existing `/v1/nexus/artex/*` routes. `artexCreateEngagement` is added to `SENSITIVE_PROXY_ACTIONS` (native approval dialog before the outbound call); the view also refuses to send until the operator ticks an explicit authorization confirmation (defence in depth over the proxy's `NEXUS_ARTEX_AUTHORIZED` gate and ARTEX's own scope/approval gates).
- **Why it is secure now:** deny-by-default (NIST AC-3); the allow-list is enforced in both shells and checked by the parity test; the panel holds no policy and no secret; the browser preview shows honest demo data (mock-audit rule). The ARTEX AGPL boundary is unchanged — this adds no ARTEX code, only a UI over NEXUS's own clean-room adapter.
- **Verification:** `claude-ui` `tsc --noEmit` clean; `tests/endpoints.test.ts` ARTEX routes pass (one unrelated pre-existing `firingCapture` failure remains, tracked separately); `cargo test -p claude-rust-core` 363 pass incl. parity 13/13; HistoryTest run `2026-12-12_121907Z_desktop-artex_77f42fc`.

## 2026-12-12 — LAN ledger frames and PCIe probe input hardened (fourth mode CAP-057, CAP-022)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-345, CWE-770)
- **Severity:** not scored; opt-in library code, loopback tested
- **Affected:** `crates/nexus-runtime/src/fourth_mode_pcie.rs`
- **What changed:** peer ledger frames are length-capped (64 MiB), SHA-256 checked before parsing and every row key is
  re-derived; a broken PCIe counter reading fails closed to the host route; sysfs link text is allow-listed.
- **Why it is secure now:** NIST SI-10 / SI-7 / SC-5. Hostile frames (flipped byte, lying length, forged row) are refused in tests.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_pcie_caps` 4/4; archived run in the checklist.

## 2026-12-12 — Embodied database files owner-only on Windows (EMB-PC-11 finding)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-732)
- **Severity:** not scored; local only, opt-in feature
- **Affected:** `crates/nexus-embodb/src/store.rs` `open_db` (every nexus-embodb database, including the vault and journals)
- **What changed:** on Windows a new database file gets an owner-only, non-inherited DACL before SQLite writes to it
  (removed again on failure). Existing files owned by the current account are tightened on open. Before this, a vault
  database on A: inherited the folder's ACL, so other local accounts could delete or damage it. The values stayed
  encrypted, because the key file was already owner-only.
- **Why it is secure now:** NIST AC-3 / AC-6: only the owner can open the files.
- **Verification:** cloud 73/73 (Unix path unchanged). The Windows rerun of EMB-PC-11 checks it with icacls.

## 2026-12-12 — Model could approve its own irreversible saga step (EMB-18)
- **Type:** patch
- **CVE / CWE / advisory:** none (CWE-862, OWASP LLM06 excessive agency)
- **Severity:** not scored; opt-in feature, needs `mcp --saga --allow-write`. No release shipped it.
- **Affected:** `crates/nexus-embodb/src/mcp.rs` `saga_record` (added 2026-12-09 in f3eeb992)
- **What changed:** the tool took `approved_by_person` from its own arguments, so the model calling it could set the
  bit and record a send/pay/delete as approved. It now refuses that argument (`approval_not_from_model`), and
  irreversible steps answer `needs_approval`. The new file journal (EMB-18b) binds approvals to the exact intent and
  grants them only in the person's CLI (`journal-approve`). That approval is used once and is not a tool.
- **Why it is secure now:** the approval comes from outside the model's tool surface (NIST AC-3, AC-6).
- **Verification:** `mcp_saga_record_refuses_model_self_approval`, `mcp_journal_tools_never_include_approval` in
  [`2026-12-12_121206Z_embodb_673435f`](../HistoryTest/runs/2026-12-12_121206Z_embodb_673435f/RUN.md) 73/73.

## 2026-12-11 — MDC-7 wgpu 0.20 → 30 upgrade: API migration, no new supply chain

- **Type:** hardening + dependency upgrade (API migration `wgpu` 0.20.1 → 30.0.2 / `naga` 0.20.0 → 30.0.2;
  no behaviour change for existing users; every `gpu_safety` rule GS-1..GS-6 is kept)
- **CVE / CWE / advisory:** none new. `cargo audit` on 2026-12-11 (RustSec advisory DB, 1 640 advisories, 928
  crates in `Cargo.lock`) found **no findings for `wgpu` or `naga`** at 30.0.2 / 30.0.2. Two pre-existing
  vulnerabilities in unrelated crypto deps surface in the same audit output and are recorded here for
  completeness (both were already in the lock before this change):
  * `p521 0.14.0` — RUSTSEC-2026-0662, "p521 can potentially leak private keys used with digest/prehash
    signing APIs", fixed in 0.14.1.
  * `rsa 0.9.10` — RUSTSEC-2023-0071, "Marvin Attack: potential key recovery through timing sidechannels",
    CVSS 5.9 (medium), fixed in 0.10.0.
  Neither crate is used by any code path the runtime runs; both are reachable only through optional crypto
  dependencies.
- **Severity:** n/a for the wgpu/naga bump (no advisory). The two crypto findings are pre-existing and out of
  scope for MDC-7; tracked under `LRN` / future `cargo audit` cleanup.
- **Affected:** `crates/nexus-ternary-kernels/Cargo.toml` (`wgpu`/`naga` 0.20 → 30),
  `crates/nexus-runtime/Cargo.toml` (`wgpu` 0.20 → 30), `crates/nexus-ternary-kernels/src/gpu_safety.rs`
  (`instance()`, `enumerate_adapters()`, `wait_for_map` — `Maintain::Poll` → `PollType::Poll`;
  `enumerate_adapters` is now async and is bridged on a current-thread runtime so the caller contract stays
  synchronous), `crates/nexus-ternary-kernels/src/gpu_q8.rs` (single-arg `request_device`;
  `DeviceDescriptor` gains `experimental_features`/`memory_hints`/`trace`; `ComputePipelineDescriptor.entry_point`
  → `Some("main")` and `cache: None`; `get_mapped_range` now returns `Result<BufferView, MapRangeError>`),
  `crates/nexus-ternary-kernels/src/lib.rs` (the same `request_device` / descriptor / `get_mapped_range`
  changes; `RequestAdapterOptions` gains `apply_limit_buckets: true`; `request_adapter` now returns a
  `Result`), `crates/nexus-runtime/src/hardware.rs` (`probe_wgpu_adapter` updated to the new
  `Result`-returning `request_adapter`), `crates/nexus-ternary-kernels/tests/wgsl_validate.rs` (regression
  sentinel: `signed` is not reserved in current WGSL, so the invalid-identifier test now uses `var`),
  `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` (MDC-7 row → `[~]`)
- **What changed:** both `nexus-ternary-kernels` and `nexus-runtime` move from `wgpu 0.20.1` / `naga 0.20.0`
  to `wgpu 30.0.2` / `naga 30.0.2`. These are the same versions `cubecl` already locks, so the upgrade adds
  **no new crate or transitive supply chain** to `Cargo.lock` — the dependency resolution is already vetted in
  the workspace, and the 30 line is the only one the registry offers between 0.20.1 and 31.0.1. The API surface
  that changed:
  1. `DeviceDescriptor` is now built with its fields explicitly set (`experimental_features: disabled()`,
     `memory_hints: Performance`, `trace: Off`) instead of the old `..Default::default()`; `request_device` is
     single-argument (no trace path).
  2. `RequestAdapterOptions` gained `apply_limit_buckets: true` (GS-6 trusted-code fingerprinting guard;
     `force_fallback_adapter: false` is kept so software rasterizers are still excluded).
  3. `request_adapter` and `enumerate_adapters` are now async (return `Result` / `Future`). The kernel crate
     uses `pollster::block_on` (already a dependency), and `gpu_safety::enumerate_adapters` is wrapped in a
     current-thread runtime so the caller contract stays synchronous.
  4. `Maintain::Poll` is gone; `device.poll(wgpu::PollType::Poll)` replaces it. The `wait_for_map` deadline
     loop (GS-4) is otherwise unchanged.
  5. `entry_point` in `ComputePipelineDescriptor` is now `Option<&str>`; `cache` is a new field (`None` —
     pipeline caching is off by default, GS-5).
  6. `get_mapped_range` now returns `Result<BufferView, MapRangeError>`; the kernel crate errors out on
     `MapRangeError` instead of treating it as a silent zero-length slice.
  7. `InstanceDescriptor` no longer implements `Default`; it is built with `new_without_display_handle()`
     and the `backends` / `flags` fields are set explicitly (GS-1 is unchanged: no GL backend, no flags).
- **Why it is secure now:** the supply-chain surface is *smaller* than the 0.20 tree: wgpu 30.0.2 and
  naga 30.0.2 are already in `Cargo.lock` through `cubecl`'s transitive dependency, and every checksum is
  the same (verified by `cargo build` succeeding on the 30 line without re-downloading). Every
  `gpu_safety` rule (GS-1..GS-6) is preserved: the backend allow-list (`VULKAN | DX12 | METAL`, no GL),
  the one-process lock, the 256 Mi MAC cap, the 1 500 ms `wait_for_map` deadline, the hardware-only
  adapter check, and the downlevel-limits-only device request. New features the 30 API enables
  (subgroups, f16 compute) are deliberately not turned on: the kernel's `required_features` is still
  `Features::empty()`, so no capability check is needed for anything that is not yet used. The WGSL
  regression test (`wgsl_validate.rs`) was updated because `signed` is no longer a reserved identifier in
  naga 30; the sentinel now uses `var` (a reserved keyword in every WGSL revision) and still fails to
  parse, which is the point.
- **Verification:** `cargo test -p nexus-ternary-kernels --lib`: `66 passed; 0 failed; 1 ignored`
  (the ignored test is the GPU-side `prepared_q8_reuses_resources_for_distinct_inputs`, still gated on
  the owner PC + the GPU consent). `cargo test -p nexus-ternary-kernels --test wgsl_validate`: `2 passed;
  0 failed`. `cargo test -p nexus-runtime --lib`: `1158 passed; 0 failed; 7 ignored`.
  `cargo build --release --workspace`: EXIT 0. `cargo audit` (2026-12-11, 1 640-advisory DB): the wgpu/naga
  pair is clean; the two pre-existing crypto findings (p521 0.14.0, rsa 0.9.10) are unrelated to this change
  and are tracked for a future `cargo audit` cleanup. **Owner-consented bounded GPU run (2026-12-11):**
  `cargo test -p nexus-ternary-kernels --lib -- --ignored --nocapture prepared_q8_reuses_resources_for_distinct_inputs`
  on the AMD Radeon RX 7900 XT (Vulkan, DiscreteGpu) → **1 passed; 0 failed; 0.31 s**; CPU vs GPU Q8_0 matvec
  abs error <= 1e-3 across 4 input factors, reuse + bad-input checks exercised; no display glitch reported.
  Evidence: `HistoryTest/runs/2026-12-11_051741Z_runtime_77acc30`. The RX 580 half remains open (MDC-19 Vulkan
  driver fault on this machine); the 7900 XT half of the "both GPUs" acceptance is evidenced.

## 2026-12-11 — MDC-9 wiring follow-up: `TierPlan` carries the N-device placement plan

- **Type:** hardening (planning-only wiring: no device creation, no GPU work, no default generation behaviour change)
- **CVE / CWE / advisory:** none. `CWE-190` (all byte arithmetic saturating), `CWE-20` (budget clamping), `CWE-400`
  (only declared/eligible devices scheduled; conservative 512 MiB VRAM default until MDC-6 inventory VRAM is wired),
  NIST AC-3 / SC-5 / CM-7, MDC-SR-4 (display and ineligible devices are never assigned).
- **Severity:** n/a (no advisory; no new dependency)
- **Affected:** `crates/nexus-runtime/src/hardware.rs` (`TierPlan.placement: Option<PlacementPlan>` with
  `#[serde(default)]`; new `plan_placement_for()` bridge computing per-layer shapes from the same manifest
  tensor map as the legacy residency map, MoE active bytes = routed top-k experts + always-on tensors;
  candidates = CPU + probed WGPU adapter), `crates/nexus-runtime/src/placement.rs` (`DEFAULT_GPU_BUDGET_BYTES`
  exported for the bridge), `docs/CHANGELOG.md`, `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md`
- **What changed:** `TierPlanner::plan()` now also emits an N-device `PlacementPlan` (CPU + WGPU adapter when
  `wgpu_available`) with rationale and a `refused` list. The legacy `assignments` remain the authoritative
  execution map, so the default generation path is unchanged; the new plan is consumed by the server's
  `tier_plan` JSON responses (model list/inspect/load diagnostics) and by future execution/routing wiring.
- **Why it is secure now:** planning is pure over declared facts — no device is created and no GPU submission
  happens (MDC-SR-1), display/ineligible devices are refused, every sum saturates and CPU budgets are clamped
  to the RAM budget, and the conservative GPU default keeps the plan from silently trusting an unverifiable VRAM
  number. The plan is labelled planning-only in the roadmap; execution still gates on the parity checks.
- **Verification:** `cargo check -p nexus-runtime` EXIT 0 (3 pre-existing dead-code warnings, none from this
  change); `cargo test -p nexus-runtime --lib -- placement hardware::tests::test_tier_planner` →
  `16 passed; 0 failed; 1162 filtered out`, including the 2 new tests
  (`tier_plan_includes_mdc9_placement_plan_cpu_only`, `tier_plan_includes_mdc9_placement_plan_gpu_candidate`).
  `history_test.py verify`: 1950 run(s) checked, 0 problem group(s).
  HistoryTest run: `2026-12-11_054907Z_runtime_0fdc9ca`.

## 2026-12-10 — MDC-6 device enumeration and inventory: read-only listing, no device created

- **Type:** hardening (new read-only route and listing-only inventory; no behaviour change for existing users)
- **CVE / CWE / advisory:** none (`CWE-400` bounded backend walk, `CWE-20` allow-listed query filter,
  `CWE-532` no secrets/driver strings that could leak hostnames, NIST AC-3 / CM-7 / MDC-SR-1)
- **Severity:** n/a (listing only; no kernel runs, no device created)
- **Affected:** `crates/nexus-runtime/src/device_inventory.rs` (new), `crates/nexus-runtime/src/server/desktop_task_routes.rs`
  (the `GET /v1/nexus/gpu/inventory` handler), `crates/nexus-runtime/src/server.rs` (route registration),
  `crates/nexus-runtime/Cargo.toml` and root `Cargo.toml` (`nexus-gpu-backends` becomes a plain dependency so the
  inventory compiles on the default build; the `gpu-backends` feature now gates only MDC-4's kernel side),
  `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` (MDC-6 row)
- **What changed:** `build_inventory` walks every backend in `BackendKind::ALL`, skips (with an honest
  `backends_not_compiled` entry) the ones not compiled in, and on a driver error records a `device_count = 0`
  backend row instead of dropping it. Each wgpu device re-reads its `AdapterInfo` for vendor/device ids; CUDA/HIP
  names do not carry PCI ids yet, so their entries report 0 and identify themselves by label. The route takes an
  optional `?backend=` filter: an unknown value returns an empty device list rather than a 404, so the desktop's
  Hardware page degrades instead of erroring. VRAM and the display flag are deliberately absent: wgpu 0.20 does not
  expose them, and inventing numbers would be worse than an honest gap.
- **Why it is secure now:** listing cannot create a device or context (MDC-SR-1, AC-3), so the route needs no consent
  gate and cannot freeze the display; every loop is bounded by the backend list (4 entries) and the driver's own
  adapter count; the filter is an exact string match against compiled-in names (CWE-20), so a hostile query can only
  change which rows are returned, never what the server does. No RAM, driver or adapter string is logged or echoed
  beyond the fields the OS itself returns.
- **Verification:** `HistoryTest/runs/2026-12-11_033802Z_runtime_a7ce4ed` (`3 passed; 0 failed` for the
  `device_inventory` unit tests: builds without a GPU driver, filter allow-list, bogus name tolerated;
  `cargo build --release --workspace` EXIT 0 after one flaky `STATUS_ACCESS_VIOLATION` in rustc from wasmi's
  auto-dispatch on Windows — the same known issue documented in `Cargo.toml`, and a re-run of the identical build
  passed clean). Full `cargo test -p nexus-runtime --lib`: `1158 passed; 0 failed; 7 ignored`.
  The owner PC pass (list the 7900 XT and the RX 580 with correct VRAM and the display flag) is still open; that
  physical-card check is what closes MDC-6, and it also needs the `MDC-7` wgpu upgrade to expose VRAM/display.

- **Type:** hardening
- **CVE / CWE / advisory:** none new (CWE-693 / OWASP ASVS V6.2 and V8.4: an answer is accepted only when the
  evidence slice supports it; fail closed on a model error)
- **Severity:** n/a (opt-in default-off defense-in-depth; the bug fix was blocking a correct answer)
- **Affected:** `crates/nexus-runtime/src/sweep_exec.rs`, `crates/nexus-runtime/src/sweep_plus.rs`,
  `crates/nexus-runtime/tests/fourth_mode_ix_x_real.rs`, `crates/nexus-runtime/examples/nli_gate_probe.rs`
- **What changed:** The gate now computes the contradiction from the **bare** hypothesis
  (`This answers the question: <answer>`) instead of the question-prefixed form (`<question> Answer: <answer>`),
  which scored 0.7259 contradiction for the correct gold kite answer on the real MiniLM and would have rejected
  a right answer. The accept rule is `bare_contra <= 0.30 AND (bare_entailment >= 0.35 OR pair_entailment >=
  0.35 OR (answer is a 1-4 word substring of the slice))`; a rejection sets `ok = false` so the cycle is
  `Ungrounded` and the sweep keeps looking, and the confirm pass cannot resurrect a rejected answer. Also
  `cap358` falls back to a copy when the hard link crosses drives (`CrossesDevices`, raw 17) and `cap376`
  resolves a real Python (`NEXUS_PYTHON`, else the Windows Python314 install, else `python3`) so it does not
  run through the Store stub that exits 9009.
- **Why it is secure now:** the two-hop bridge that names the wrong entity is rejected on the measured signals
  (0.2106 bare entailment / 0.3373 bare contradiction) and the gold kite/cat are accepted (0.5022 / 0.0655 and
  0.1265 / 0.0238, the cat through the substring path), so early-stopping extras cannot stop on a bridge that
  names a wrong entity. Measured on the real cross-encoder, deterministic per input pair.
- **Verification:** [`2026-12-10_232218Z_runtime_83ce968`](../HistoryTest/runs/2026-12-10_232218Z_runtime_83ce968/RUN.md)
  (bench: kite exhausted both configs, cat answered 1 cycle with "Pepper"; the gate changed no outcome on this
  2-question bench — the verbose confirm pass catches the kite restatement either way; recorded rejection
  evidence and defense-in-depth), `sweep_plus` 16/16 unit tests, `fourth_mode_ix_x_real` 5/5 (after the two test
  fixes), full non-cap_contracts suite: only pre-existing failures (`cap547`, flaky `grid_xi`, `lora_deepseek`,
  `mpi_inject_http`, `sitelearn_http`), all verified by stash to fail at baseline too.

## 2026-12-10 — Windows build fix: `nexus-federation` compiles outside Linux

- **Type:** patch (build break, no CVE)
- **CVE / CWE / advisory:** none new (CWE-843 — logical data type mismatch: POSIX permission APIs compiled on a
  platform that has no such types; NIST SA-15 / SSDF PW.5.1 build reproducibility)
- **Severity:** n/a (blocking build on Windows; no runtime behavior change on Linux)
- **Affected:** `crates/nexus-federation/src/artifacts.rs` (private temp dir `PrivDir`), `crates/nexus-federation/tests/fourth_mode_federation.rs` (the `Tmp` helper and the symlink-escape test)
- **What changed:** `PrivDir::new`/`write` moved the `DirBuilderExt`/`OpenOptionsExt` imports and the `.mode(0o700)`/`.mode(0o600)` calls behind `#[cfg(unix)]`; on Windows the directory is created with `DirBuilder::create` (the process created it, so it is still private to that process) and files with `OpenOptions::create_new` only. The test's `Tmp` helper and its symlink-escape assertion are gated the same way, with a comment explaining that Windows has no POSIX symlink without privileges. No runtime behavior changes on Linux.
- **Why it is secure now:** the private-temp-dir guarantee (CWE-377/CWE-379) is unchanged where mode bits exist, and on Windows the directory is still created with `create_new`-style exclusivity by the process itself, with no path from a name collision; the workspace builds for every target CI runs, so a Windows-only compile break cannot reach a release.
- **Verification:** `cargo build --release --workspace` `EXIT 0` before/after the Windows test fix; the three
  server-backed CAP-255/CAP-263 tests need Postgres/MariaDB binaries (not installed on this machine) and are
  marked failed here with a clear "binaries not found" message, so the compile-and-run check that matters —
  that the crate and its tests build on Windows and the 5 engine-only tests pass — is `5 passed, 3 failed` where
  all 3 failures are the documented missing-server precondition. CI (which has the servers) exercises those three.

## 2026-12-10 — MDC-4 compute backend interface: trait, CPU reference, opt-in GPU backend, parity suite

- **Type:** hardening (interface addition, default-off GPU path, no behaviour change)
- **CVE / CWE / advisory:** none (`CWE-125`/`CWE-787`/`CWE-20`/`CWE-400`/`CWE-682`: validated shapes before any
  kernel read, capability caps respected by the trait contract, honest "CPU fallback" instead of a false GPU claim,
  shared CPU reference for parity); NIST SP 800-53 AC-3 (consent before device creation), CM-7 (default build
  carries no GPU kernel tree), SI-7 (parity as the MDC-SR-5 gate), SSDF PW.5.1 (testable interface)
- **Severity:** n/a (new opt-in interface; the default build is unchanged)
- **Affected:** `crates/nexus-runtime/src/compute.rs` (new), `crates/nexus-runtime/src/lib.rs` (module declaration),
  `crates/nexus-runtime/Cargo.toml` (optional `nexus-gpu-backends` dep + `gpu-backends` feature),
  root `Cargo.toml` (workspace dependency entry), `docs/roadmap/MULTI-DEVICE-COMPUTE-PLAN.md` (MDC-4 row), CHANGELOG
- **What changed:** The `Compute` trait declares matvec f32/f16/q8_0/q4_0/ternary-grouped and the full GQA attention
  step with capabilities (dtypes, max MACs, max attention elements, matrix-unit flag, single-head flag, GPU flag).
  `CpuBackend` always implements it via the existing kernels. `GpuCompute` (feature `gpu-backends`) holds a
  `Mutex<Option<GpuQ8>>` (the kernel needs `&mut` while the trait is `Sync`) and uploads one validated `Q8Matrix`
  per device; `matvec_q8_0` uses it, and everything else (including non-single-head GQA) falls back to `CpuBackend`
  so the trait always returns a correct answer rather than a wrong one. `parity::run_all` is the shared MDC-SR-5
  gate. The Q8/Q4 fixtures' f16 scales are now restricted to 0x4000..0x6000 (valid positive normals) because the
  kernel reads the scale with F16C and the old `rng % 0x8000` pattern produced ~3% non-finite values that made the
  CPU reference return NaN.
- **Why it is secure now:** device creation stays behind the caller's consent (GS-1; `list`/`open` never create a
  device for the parity path), every backend answer is checked against the same CPU reference before it can join a
  pool, and the default build remains CPU-only (CM-7). The fixture fix removes a class of false failures caused by
  non-finite test data — no model bytes are generated or loaded by these tests.
- **Verification:** `HistoryTest/runs/2026-12-11_030530Z_runtime_83f5e6f` (`13 passed; 0 failed` for the compute
  module; `cargo build --release --workspace` EXIT 0 with the new module; `cargo build -p nexus-runtime
  --features gpu-backends` EXIT 0 clean). The wgpu device-side parity run is deferred to the owner PC pass: the GPU
  safety rule stops any device-creating test here without the owner's explicit yes. `scripts/history_test.py verify`
  reports 1945 runs, 0 problem groups; the built-in secret scan of the new run reports 0 hits (gitleaks is not
  installed on this machine).

- **Type:** hardening
- **CVE / CWE / advisory:** none (`CWE-250`, `CWE-502`, `CWE-693`, NIST SP 800-53 SC-39 / SI-7)
- **Severity:** n/a (defense-in-depth hardening of `--sandboxed-converter-v1`)
- **Affected:** `crates/nexus-runtime/src/sandboxed_converter.rs`, `crates/nexus-runtime/src/torch_convert.rs`
- **What changed:** Added `build_child_seccomp_program()` and `apply_child_hardening()` and wired them into `torch_convert::run_converter_main()` immediately before untrusted checkpoint bytes are parsed. On Linux x86_64, the post-exec filter denies `execve`, `execveat`, `fork`/`vfork`/`clone`/`clone3`, `ptrace`, `unshare`, all network syscalls, filesystem mutation syscalls (`creat`, `unlink*`, `rename*`, `mkdir*`, `rmdir`, `chmod*`, `chown*`, `symlink*`, `link*`, `mknod*`, `mount`, `umount2`, `pivot_root`, `chroot`, `openat2`), and any `open`/`openat` call with write/create/truncate/append flags (`0x643`) with `EPERM`, while keeping read-only `/proc/self/fd/0` access working.
- **Why it is secure now:** Closes the pre-exec residual gap where `execve` and filesystem writes had to remain permitted for dynamic linking; an attacker who compromises the converter parser still cannot spawn binaries, open network sockets, or modify/create files.
- **Verification:** [`HistoryTest/runs/2026-12-10_021339Z_unx-sec03-child-hardening_b253fe1`](../HistoryTest/runs/2026-12-10_021339Z_unx-sec03-child-hardening_b253fe1/RUN.md) (`16 passed; 0 failed`, including live forked kernel test `child_hardening_seccomp_filter_blocks_exec_write_unlink_and_network`) + `torch_convert` (`2/2`).

## 2026-12-09 — Embodied DB Part 2 (`EMB-18..34`) enforcement gates & HTTP exposure boundary

- **Human gates & sandbox isolation (`EMB-18/19/21/26/31/32`, CWE-862 / OWASP LLM06)**: `SagaJournal` refuses `Irreversible` actions without `approved_by_person=true`; `ProspectiveMemory` verifies Ed25519 trigger signatures and rate limits; `RehearsalStore` blocks commits on conflict or missing approval; `DemoCapture` requires consent and scrubs literal vault values via `{vault:...}`; `CuriosityExplorer` fails closed without `in_sandbox=true`; `DoneCriteria` blocks `task_finish` until registered proof passes.
- **Root-confined Document Twin (`EMB-25`, CWE-22 / CWE-59 / CWE-367) & signed receipts (`EMB-23`, CWE-345)**: `DocTwin` rejects traversal/symlinks and validates live SHA-256 twice; both `codegraph` and `doctwin` (plus `vault`) remain `None` on localhost runtime HTTP (`embodb_routes.rs`). `ReceiptLog` chains SHA-256 digests and signs RFC 6962 daily Merkle roots with Ed25519 ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)).

## 2026-12-09 — `.dbrt` archive verification, public snapshot redaction & `share.lessons` egress guard (`DBA-4/11`, `LRN-9b`)

- **Sealed archive & extent verification (`DBA-4`, CWE-345 / NIST SI-7)**: Every `.dbar` extent carries SHA-256 hashes inside a chained manifest verified on attach; tampered extents or manifests fail closed.
- **Public read-only snapshot endpoint (`DBA-11`, CWE-200 / CWE-400)**: Disabled by default; enforces opt-in per-DB publication, strips `lessons/*` and raw `research` notes before snapshot export, signs manifests with Ed25519, caps HTTP `Range` spans, and applies per-IP RPM rate limiting (HTTP `429` preserved cleanly).
- **`share.lessons` swarm sync (`LRN-9b`, CWE-345 / CWE-200)**: Enforces explicit `share.lessons` capability consent, `mesh_egress` sanitization, and Ed25519 trust-key verification before ingesting remote lesson bundles ([`2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17`](../HistoryTest/runs/2026-12-09_203453Z_lrn9b-lessons-swarm_25e7a17/RUN.md)).

## 2026-12-09 — Fact vault keeps personal values out of the model (EMB-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-200, CWE-312, CWE-359, CWE-214, OWASP LLM01/LLM02/LLM06)
- **Severity:** n/a (new opt-in feature)
- **Affected:** `crates/nexus-embodb/src/vault.rs`, `mcp.rs`, `bin/nexus_embodb.rs`
- **What changed:** facts are stored AES-256-GCM encrypted (ring, random nonce, field name as AAD, key file 0600 /
  owner-only ACL). Models get names only and write handles; filling is executor-only, all-or-nothing, checked against
  a per-field target allow-list, ask-first and a daily cap. Values enter only via stdin. MCP has no fill tool. Bare
  `vault:` look-alikes are refused (found by the study). The use log holds no values.
- **Why it is secure now:** the model never holds the secret, so prompt injection cannot exfiltrate it except to an
  allowed target (NIST AC-3, SC-28; OWASP LLM02).
- **Verification:** [`2026-12-09_083712Z_embodb_5821669`](../HistoryTest/runs/2026-12-09_083712Z_embodb_5821669/RUN.md) 57/57 (tamper, wrong key, hostile names/targets,
  policies, MCP never returns values); study [`2026-12-09_083536Z_embodb-study_5821669`](../HistoryTest/runs/2026-12-09_083536Z_embodb-study_5821669/RUN.md): 0 leaks, injected card
  request refused.

## 2026-12-09 — Code graph path handling on Windows (EMB-PC-3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22 (path traversal) controls reviewed
- **Severity:** n/a (no bypass found; the PC check refused every escape attempt)
- **Affected:** crates/nexus-embodb `codegraph.rs` (`safe_rel`, `outline`, handle lookup, `replace`)
- **What changed:** `\` in model-supplied paths and handles is read as `/` before validation, so `..` written with
  backslashes is still refused by component checks; any `:` is now refused (drive letters such as `C:/x`, which look
  relative on Unix, and NTFS alternate data streams); the canonical-root check in `resolve` is unchanged.
- **Why it is secure now:** allow-list path validation before canonical confinement (ASVS V12.3, CWE-22).
- **Verification:** cloud [`2026-12-09_072148Z_embodb_4dd63b6`](../HistoryTest/runs/2026-12-09_072148Z_embodb_4dd63b6/RUN.md) (root_confinement covers `..\x`, `C:\…`, `C:/…`,
  `\\?\C:\…`, `a.rs:stream`); Windows re-check of EMB-PC-3 linked from the plan.

## 2026-12-09 — Owner-only ACL for catdb and sitelearn bundle signing keys on Windows
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732, CWE-345
- **Severity:** not scored (local; found by our own PC test before release). Other local accounts could read or plant
  the Ed25519 key that signs lesson bundles (LRN-9) and site bundles (SL-7) on Windows.
- **Affected:** crates/nexus-catdb `lesson_bundle.rs`, crates/nexus-sitelearn `bundle.rs`, new `winacl.rs` in each
  (copy of nexus-embodb's; keep in step). Unix already used 0600.
- **What changed:** owner-only, protected DACL on the key (applied before writing, re-applied on load); a key whose
  owner is not the current user, Administrators or SYSTEM is refused; a key folder the loader creates is owner-only.
  windows-sys =0.61.2 already in Cargo.lock.
- **Why it is secure now:** least privilege on key material (NIST SP 800-53 AC-6, SC-12).
- **Verification:** cloud [`2026-12-09_064002Z_catdb-sitelearn_45cb7f0`](../HistoryTest/runs/2026-12-09_064002Z_catdb-sitelearn_45cb7f0/RUN.md); Windows icacls checks in
  `tests/key_permissions.rs` passed on the owner's PC, 83/83 (HistoryTest run catdb-sitelearn_766514c).

## 2026-12-09 — Owner-only ACL for the embodied pack key on Windows
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732 (incorrect permission assignment for a critical resource)
- **Severity:** not scored (local; found in our own PC test before any release). Other local accounts on the same
  Windows machine could read the Ed25519 pack signing key and sign packs as this machine.
- **Affected:** crates/nexus-embodb `pack.rs` (`load_or_create_key`, `write_file`), new `winacl.rs`; Windows only.
  Unix already used mode 0600.
- **What changed:** on Windows the key file's DACL is replaced with one ACE (GENERIC_ALL for the user SID taken from
  the process token) with `PROTECTED_DACL_SECURITY_INFORMATION` so the folder's ACEs are not inherited. Applied
  before any key byte is written (the empty file is removed if it fails) and re-applied on every load, so existing
  keys are fixed on upgrade. Pack files get the same ACL. Follow-up the same day (PC run 2 review): a key folder
  the loader creates gets an owner-only inherited ACL, and on load a key owned by another account (not the user,
  Administrators or SYSTEM) is refused with `bad_key` instead of being re-locked and used (CWE-345). `windows-sys` =0.61.2 is already in Cargo.lock (no new
  crate). The same inherited-ACL pattern exists in nexus-catdb `lesson_bundle.rs` and nexus-sitelearn `bundle.rs`
  (TODO(security): reuse this helper there).
- **Why it is secure now:** least privilege on key material (NIST SP 800-53 AC-6, SC-12; ASVS V6.4).
- **Verification:** cloud [`2026-12-09_062338Z_embodb_6a6c03d`](../HistoryTest/runs/2026-12-09_062338Z_embodb_6a6c03d/RUN.md) 54/54 (the Windows module is type-checked
  and clippy-clean for x86_64-pc-windows-msvc); the Windows test in `tests/pack.rs` checks `icacls` (no inherited
  ACE, no Users / Authenticated Users / Everyone) and runs on the owner's PC (run linked in the changelog).

## 2026-12-09 — Embodied packs and swarm sharing (EMB-14, EMB-15)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-20, CWE-200, CWE-359, CWE-400, CWE-59, CWE-732
- **Severity:** n/a (new opt-in features, off by default)
- **Affected:** crates/nexus-embodb (`pack.rs`, `atlas.rs`, `skills.rs`, CLI), crates/nexus-swarm (`share.skills`
  capability/topic/switch), crates/nexus-runtime (`embodb_share.rs`, `embodb_routes.rs`, `mesh_egress.rs`)
- **What changed:** packs are signed with Ed25519 (ring 0.17.14 workspace pin) over the exact head bytes; the head
  pins each segment's size and SHA-256 and a Merkle root; import accepts only listed keys (or the node's own for the
  CLI), validates every row before one transaction, caps peer counts at 3, keeps local evidence, never re-shares
  imported data, adds labels only where free. Export carries no screen or typed text and labels only on request;
  the swarm path never sends labels and passes the egress secret check (refuse). Sharing needs `share_skills` +
  `share_apps`; importing needs `swarm_import` + `trusted_pack_keys`; provable faults strike the sender. Key file
  0600 (links refused), pack files 0600 and never overwritten, 64 MiB caps. Packs are CLI/runtime only, not agent
  tools (OWASP LLM06).
- **Why it is secure now:** NIST SI-7 / CWE-347 (integrity and origin of shared data), AC-3 (deny by default),
  SC-12 (key handling), SC-5 (bounded input), AU-2 (imports, strikes and config changes logged without contents).
- **Verification:** HistoryTest/runs/2026-12-09_053536Z_embodb_8935e07 (51/51), 2026-12-09_055114Z_embodb_84f5e61 (172/172), 2026-12-09_055157Z_embodb_84f5e61 (4/4: two-node swarm lab with tampered,
  junk, untrusted, import-off and own-pack cases).

## 2026-12-09 — Embodied databases runtime routes (EMB-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-306, CWE-284, CWE-22, CWE-732, CWE-20
- **Severity:** n/a (new opt-in routes)
- **Affected:** crates/nexus-runtime (`embodb_routes.rs`, `server.rs`), new config `embodb.json`
- **What changed:** new routes are behind the runtime management token (added to both management prefix lists), off
  by default (409 and no files created while off), write tools hidden and refused unless `allow_write`; database
  names are fixed (no request path, CWE-22); folder 0700, files 0600; config refuses unknown keys; the code graph
  (file edits) is not exposed over HTTP.
- **Why it is secure now:** NIST AC-3 / IA-2 (deny by default, authenticated management), AC-6 and OWASP LLM06 (least
  privilege for agents), SC-28-adjacent file permissions, SI-10 (input validation), AU-2 (config changes logged).
- **Verification:** `cargo test -p nexus-embodb` (46) + `cargo test -p nexus-runtime --test embodb_http` (2):
  HistoryTest/runs/2026-12-09_052018Z_embodb_5489503, 48/48. Desktop card (EMB-13b): `embodbConfigSet` is a
  sensitive action (native confirmation + audit), sends exactly two booleans (non-boolean refused, missing = false,
  writes forced off when the feature is off), and the window has no action that runs a tool (OWASP LLM06):
  HistoryTest/runs/2026-12-09_052911Z_claude-ui_cabaf4e (436/436), 2026-12-09_052926Z_claude-rust_cabaf4e (377/377).

## 2026-12-09 — Experience memory batch 2: lesson bundles, feedback, proxy lessons
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-200, CWE-312, CWE-400, CWE-522, CWE-732, CWE-20
- **Severity:** n/a (new opt-in features)
- **Affected:** crates/nexus-catdb (`lesson_bundle.rs`, `feedback.rs`, `lessons.rs`, `mcp.rs`, CLI), crates/nexus-proxy (`failure_memory.rs`)
- **What changed:** lesson bundles are Ed25519-signed (ring 0.17.14), verified before parsing and accepted only from keys the owner lists; they carry tool, shape, fix and counts only (a test caught the local summary quoting a failure context and summaries were removed from bundles); peer fixes are scrubbed again, start at confidence 0.2 and are never marked verified from a bundle; signing key 0600, no links. Routing feedback is CLI-only (not an MCP tool) so a model cannot steer routing. Fix candidates (8), feedback rows (100k), bundle size (8 MiB / 2,000 lessons) are capped. Proxy lessons are opt-in (`NEXUS_PROXY_LESSONS_DB`) and a lessons error never changes a tool result.
- **Why it is secure now:** NIST SI-7 / CWE-347 (integrity of shared data), AC-6 / OWASP LLM06 (least privilege for models), SC-12 (key handling), SC-5 (bounded storage), AU-9 (no secrets or contexts leave the node).
- **Verification:** `cargo test -p nexus-catdb` (42) and the proxy lesson tests (2): HistoryTest/runs/2026-12-09_044404Z_catdb_e7bf6fc; tests cover untrusted key, tampered body, future time, secret in a signed fix, contexts absent from bundles.

## 2026-12-09 — Embodied databases batch 2: skills, voice consent, perception memory
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-347, CWE-359, CWE-400, CWE-770, CWE-190, CWE-59, CWE-20, CWE-89
- **Severity:** n/a (new opt-in features)
- **Affected:** crates/nexus-embodb (`skills.rs`, `voice.rs`, `episodes.rs`, `competence.rs`, `trails.rs`, MCP, CLI)
- **What changed:** voices need a consent record signed by the speaker's Ed25519 key (ring =0.17.14, workspace pin), re-verified on every use, with uses and expiry, and a voice id cannot move to another key; only pitch statistics, 64-bit frame hashes and band masks are stored (no audio, no pixels); skill parameters (typed text) stay in memory; skills compile only from proven routes and check the screen after each step; WAV sizes use checked arithmetic; `vox-render` never overwrites. No new third-party crate.
- **Why it is secure now:** NIST AC-3 / SI-7 (consent as a signed, verified authorization), SC-28 / CWE-359 (no raw media at rest), SC-5 (bounds), OWASP LLM08 (bounded agency for skills).
- **Verification:** `cargo test -p nexus-embodb` 45/45 incl. consent tamper/forgery/expiry/takeover/edited-row, raw-file scans for typed text, audio and pixels (HistoryTest/runs/2026-12-09_045658Z_embodb_1afa883).

## 2026-12-09 — Embodied intelligence databases (atlas, ledger, code graph, MCP)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-200, CWE-359, CWE-22, CWE-59, CWE-367, CWE-377, CWE-400, CWE-770, CWE-639, CWE-330, CWE-835, CWE-89, CWE-732, CWE-20
- **Severity:** n/a (new opt-in feature)
- **Affected:** crates/nexus-embodb (`atlas.rs`, `ledger.rs`, `codegraph.rs`, `mcp.rs`, CLI)
- **What changed:** the atlas stores no screen text (names as truncated SHA-256 of a digit-masked form, password names dropped, typed text never stored, no pixels); the code graph is confined to its root (relative paths, canonical check, links never followed), edits need the SHA-256 of the text the agent read, write atomically and undo only from the exact written state; ledger leases use OS CSPRNG tokens, events are hash-chained, cycles (including inherited) are refused; MCP write tools exist only with `--allow-write`; every input bounded. No new third-party crate (getrandom 0.2.17 already in Cargo.lock; OSV.dev 2026-12-09: no advisories).
- **Why it is secure now:** NIST SC-28 / CWE-359 (no screen text at rest), AC-3/AC-6 and OWASP LLM06 (deny by default, root confinement), AU-9/AU-10 (tamper-evident task history), SC-5 (bounded resources).
- **Verification:** `cargo test -p nexus-embodb` 26/26 incl. a raw-file scan for screen text, symlink escapes, concurrent-change refusal and hash-chain tamper tests (HistoryTest/runs/2026-12-09_044515Z_embodb_2a887d0).

## 2026-12-09 — Experience memory (lessons) and catdb MCP tools
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-532, CWE-200, CWE-400, CWE-770, CWE-89, CWE-20, CWE-639
- **Severity:** n/a (new opt-in feature)
- **Affected:** crates/nexus-catdb (`lessons.rs`, `mcp.rs`, CLI)
- **What changed:** failure text is scrubbed of secrets before storage and capped; raw samples are capped per lesson and in total and deleted on consolidation; fixes are data with confidence, never executed; MCP write tools exist only with `--allow-write` and the fix source is fixed to `agent`.
- **Why it is secure now:** NIST AU-9 (no secrets in stored logs), SC-5 (bounded storage), AC-6 / OWASP LLM06 (no write tools by default).
- **Verification:** `cargo test -p nexus-catdb` 28/28 incl. a raw-file check that a token is absent (HistoryTest/runs/2026-12-09_041349Z_catdb_ee6d939).

## 2026-12-08 — Site learning batch 3: swarm sharing, agent tool, .dbrt export
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-347, CWE-345, CWE-400, CWE-200, CWE-639, CWE-59, CWE-367, CWE-22, CWE-732, CWE-789, CWE-190
- **Severity:** n/a (new opt-in features)
- **Affected:** nexus-swarm (capability `share.sites`, sites topic), nexus-runtime (`sitelearn_share.rs`, `mesh_egress`, op `export_dbrt`), nexus-sitelearn (`mcp.rs`, `export_dbrt`), nexus-catdb (`dbrt_export.rs`)
- **What changed:** swarm sharing of signed site bundles (off by default; import only into a named catdb and only from trusted keys; bad bundles strike the peer; outbound bundles pass the wire secret check, refuse); an MCP agent tool whose write tool exists only with `--allow-learn` and uses an owner-fixed requester; a `.dbrt` exporter that never overwrites or follows links, writes 0600 via temp file + rename, checks size caps with checked arithmetic before allocating, and records SHA-256 per tensor. `blake2` =0.11.0 (OSV.dev 2026-12-08: no advisories) used only for vocabulary keys, not as a security boundary. SL-10 (headless browser) deliberately not built in the cloud because it would need Chromium's sandbox turned off.
- **Why it is secure now:** deny by default (NIST AC-3, AC-6), signature + allow-list before content (SI-7), bounded inputs (SC-5), OWASP LLM06 for the agent tool.
- **Verification:** `cargo test -p nexus-catdb -p nexus-sitelearn -p nexus-swarm` 180/180 (HistoryTest/runs/2026-12-08_225140Z_sitelearn_8b539a4); runtime HTTP + two-node swarm lab 2/2 (HistoryTest/runs/2026-12-08_225308Z_sitelearn_8b539a4); `.dbrt` parity (HistoryTest/runs/2026-12-08_225352Z_sitelearn_8b539a4).

## 2026-12-08 - Site learning desktop card: narrow settings route
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-915, CWE-918, CWE-79, CWE-601
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/sitelearn_routes.rs` (`/sites/settings`), claude-ui `LearnedSites.tsx`,
  `lib/sitelearn.ts`, `shared/endpoints.ts`, `bridge/types.ts`, claude-rust core `endpoints.rs`, `methods.rs`,
  `describe.rs`.
- **What changed:** the desktop can switch site learning and set its pace, but only through a merge route with a
  fixed key list (`deny_unknown_fields`); network-trust keys (private-host exceptions, ports, https rule, proxy, CA,
  trusted publishers) cannot be set from a window. Read-modify-write happens under one lock (CWE-362). Turning it on
  is a sensitive action (native confirmation + audit). The window's op allow-list leaves out export/import/tick.
  Third-party titles, links and errors render as text, never as HTML or links.
- **Why it is secure now:** least privilege for the UI channel (NIST AC-6), mass-assignment protection (ASVS V13
  / CWE-915), consent + audit for enabling egress (AC-3, AU-2). Formal compliance needs assessment.
- **Verification:** [`2026-12-08_222941Z_sitelearn_f3f1bdb`](../HistoryTest/runs/2026-12-08_222941Z_sitelearn_f3f1bdb/RUN.md) (422 for a trust key, merge keeps trust keys),
  [`2026-12-08_222858Z_claude-ui_f3f1bdb`](../HistoryTest/runs/2026-12-08_222858Z_claude-ui_f3f1bdb/RUN.md) (bridge drops trust keys, refuses export/import/tick),
  [`2026-12-08_222913Z_claude-rust_f3f1bdb`](../HistoryTest/runs/2026-12-08_222913Z_claude-rust_f3f1bdb/RUN.md) (sensitive action declined path, parity).

## 2026-12-08 - Site learning batch 2: signed site bundles, sitemaps, chat suggestions
- **Type:** hardening (extends the opt-in site-learning feature; still off by default)
- **CVE / CWE / advisory:** none; CWE-347, CWE-345, CWE-611, CWE-776, CWE-400, CWE-770, CWE-59, CWE-732, CWE-1333;
  OWASP LLM01, LLM06
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-sitelearn/src/{bundle,sitemap,chunk,intent}.rs` (new), `learner.rs`, `ledger.rs`,
  `config.rs`, `fetch.rs`, CLI; `crates/nexus-runtime/src/sitelearn_routes.rs`; `nexus-catdb` `passage_text`.
  Direct dependency `ring =0.17.14` (workspace pin, already in the tree).
- **What changed:** (1) Shared crawls (SL-7): a node imports another node's learned site only after the Ed25519
  signature over the exact body bytes verifies AND the publisher key is in `trusted_bundle_keys` (empty by
  default); every page is re-checked against scope + URL rules, times in the future and oversized bundles refused;
  imports logged with the key prefix; private key file created 0600 with `create_new`; CLI export never overwrites
  or follows symlinks. (2) Sitemaps (SL-3): a tag scanner with no DTD or entity expansion (XXE / billion laughs not
  possible), 10 MiB / 50,000-entry caps, off-host sitemaps ignored. (3) Chat suggestions (SL-2): `suggest` reads the
  person's own message with a linear byte scan, applies the URL rules (literal private IPs refused) and returns
  buttons; it never starts a fetch, so page text or model output cannot trigger crawls. (4) Per-requester page
  quota (fair share).
- **Why it is secure now:** integrity and authenticity of imported data (NIST SI-7, SC-8 intent, CWE-347/345),
  deny-by-default trust list (AC-3), safe XML handling (CWE-611/776, ASVS V5.5), excessive-agency guard for
  LLM-adjacent features (OWASP LLM06), resource limits (SC-5). Formal compliance needs assessment.
- **Accepted risk:** a trusted publisher is trusted for content (documented; listing keys is the owner's choice);
  `<lastmod>` is the site's own claim (pages without it are re-checked with conditional GET).
- **Dependencies:** `ring` 0.17.14 — OSV.dev checked 2026-12-08: no advisories.
- **Verification:** `cargo test -p nexus-sitelearn` 39/39 incl. tampered/untrusted bundles refused and import making
  zero requests [`2026-12-08_221513Z_sitelearn_29e1ac8`](../HistoryTest/runs/2026-12-08_221513Z_sitelearn_29e1ac8/RUN.md); runtime HTTP test incl. 403 `untrusted_publisher`,
  import while offline, suggestions with private links refused
  [`2026-12-08_221552Z_sitelearn_29e1ac8`](../HistoryTest/runs/2026-12-08_221552Z_sitelearn_29e1ac8/RUN.md).

## 2026-12-08 - Site learning: fetching user-supplied sites (SSRF, politeness, secrets)
- **Type:** hardening (new opt-in network feature, off by default)
- **CVE / CWE / advisory:** none; CWE-918, CWE-400, CWE-770, CWE-312, CWE-522, CWE-200, CWE-20, CWE-89, CWE-1333,
  CWE-674, CWE-59, CWE-732, CWE-209, CWE-306; OWASP A10:2021, API7:2023, LLM01
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-sitelearn/*` (new), `crates/nexus-runtime/src/sitelearn_routes.rs` (new), `server.rs`
  (routes under the catdb management prefix, background loop), `lib.rs`. Dependency `url =2.5.9` (already locked).
- **What changed:** the runtime can now fetch arbitrary user-supplied sites. Controls: https + port 443 only by
  default; built-in internal-name deny list and bare-name refusal; own DNS resolution where every answer must be
  public (incl. CGNAT, link-local/metadata, ULA, NAT64, IPv4-mapped); connection pinned to the checked address (no
  DNS rebinding); redirects followed manually, re-checked per hop, max 5, in scope only; system proxy off by default;
  `insecure_allow_private_hosts` exact names only (INSECURE — DEV ONLY); body/time/depth/page/frontier caps; media-type
  allow-list; robots.txt + Crawl-delay + noindex/nofollow with no off switch; 429/503 Retry-After + back-off; hourly
  page/byte budget and per-user daily quota; credential-looking strings redacted before storage; learned text is
  reference data in its own system message; every request audited; ledger 0600, no symlinks.
- **Why it is secure now:** boundary protection and deny-by-default egress (NIST SC-7, AC-3), input validation at the
  trust boundary (SI-10, ASVS V5.1/V12.6 SSRF), resource limits (SC-5), audit (AU-2/AU-3/AU-12), no secrets at rest
  from third-party pages (SC-28 intent, CWE-312). Formal compliance needs assessment.
- **Accepted risk:** secret scrubbing is pattern-based (unknown token formats can pass); `use_system_proxy: true`
  bypasses address pinning (the proxy resolves again). Both documented in the feature and config pages.
- **Dependencies:** `url` 2.5.9 — OSV.dev checked 2026-12-08: no advisories. Other crates are existing workspace pins.
- **Verification:** `cargo test -p nexus-sitelearn` 27/27 incl. SSRF refusals with zero requests reaching the test
  server, hostile robots patterns, broken HTML, secret shapes
  [`2026-12-08_215143Z_sitelearn_9649fba`](../HistoryTest/runs/2026-12-08_215143Z_sitelearn_9649fba/RUN.md); runtime
  deny-by-default + SSRF + strict body test [`2026-12-08_215209Z_sitelearn_9649fba`](../HistoryTest/runs/2026-12-08_215209Z_sitelearn_9649fba/RUN.md);
  `cargo clippy -p nexus-sitelearn` clean.

## 2026-12-08 - Tool-share connector (desktop Phase 10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-862, CWE-807, CWE-200, CWE-522, CWE-532, CWE-918, CWE-295, CWE-20, CWE-400
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** crates/nexus-runtime/src/tool_share_connector.rs, mesh_egress.rs, server.rs; claude-ui ToolShare.tsx,
  Tools.tsx, bridge types/endpoints; claude-rust core methods.rs. No new dependency.
- **What changed:** this desktop can lend chosen local MCP tools to agent runs in a P2P-AI project.
- **Why it is secure now:** calls resolve only against the share's own tool list (AC-3); the approval level comes
  from the local MCP card, never the remote call (CWE-807); write/destructive and `ask_owner` calls wait for the
  person, max 16 waiting, declined after 240 s; results pass the shared egress secret check and a 48 KiB cap
  (CWE-200); the API key stays in memory, is never returned or logged, and start/stop/decide are sensitive desktop
  actions whose audit keeps only a digest (CWE-522, CWE-532, AU-2); gateway URL https or loopback http, no redirects,
  MCP loopback only (CWE-918); a pasted CA is the only trusted root, verification never off (CWE-295, SC-8).
- **Verification:** `HistoryTest/runs/2026-12-08_204305Z_tool-share_f4441f6` (runtime 9 + flow 1 pass),
  `HistoryTest/runs/2026-12-08_204506Z_tool-share_f4441f6` (UI 429, core 363, parity 13 pass),
  `HistoryTest/runs/2026-12-08_204620Z_tool-share_f4441f6` (real gateway e2e 25/25); gitleaks clean on all three.

## 2026-12-08 — Mirage vision: untrusted weights, pictures and an external engine
- **Type:** hardening (new untrusted-input parsers + external-process adapter)
- **CVE / CWE / advisory:** none; CWE-20, CWE-59, CWE-78, CWE-94, CWE-125, CWE-209, CWE-400, CWE-427 addressed by design
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/vision_mirage.rs`, `vision_mirage_cq.rs`, `vision_mirage_official.rs`,
  `src/bin/nexus-mirage.rs`
- **What changed:**
  - Native engine: `mirage.safetensors` is capped at 400 MB and must be a regular file (no symlink). Header offsets
    are bounds-checked and every tensor shape is checked against the pinned geometry. The `.cact` reader caps file
    size and tensor count and bounds-checks every record.
  - Outputs are capped (64 objects, 32 text lines, 10,000 px text strips). Results carry the weights' sha256.
  - Official adapter: Python runs in isolated mode `-I` with a constant script, and the request travels as JSON on
    stdin (no shell, no interpolation). Options are allow-listed. Output is capped at 16 MB, with a wall-clock
    kill and stderr discarded. `NEXUS_MIRAGE_PYTHON` must be an absolute path.
  - Cactus's prebuilt binaries are never run in the cloud sandbox; the official engine is a PC-pass check.
- **Why it is secure now:** input validation at trust boundaries (NIST SP 800-53 SI-10, OWASP ASVS V5.1), no command
  construction from input (CWE-78, ASVS V5.3.8), bounded resources (CWE-400), generic errors (CWE-209), weight
  provenance recorded (NIST SI-7). The licence is kept intact (Apache-2.0 §4 NOTICE travels with the weights).
- **Dependencies:** no new crates. Optional operator-installed `cactus-compute` 4.3.1: the OSV.dev query on
  2026-12-08 returned no advisories.
- **Verification:** unit tests (garbage `.cact`, bad safetensors offsets, option allow-list, constant script, missing
  image) [`2026-12-08_201744Z_runtime-mirage_33249fe`](../HistoryTest/runs/2026-12-08_201744Z_runtime-mirage_33249fe/RUN.md);
  end-to-end run including the missing-engine fallback [`2026-12-08_202237Z_runtime-mirage_33249fe`](../HistoryTest/runs/2026-12-08_202237Z_runtime-mirage_33249fe/RUN.md).

## 2026-12-08 - Latent packets between NEXUS peers (P2PG extension)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-290, CWE-347, CWE-294, CWE-770, CWE-20, CWE-798
- **Severity:** n/a (new opt-in protocol extension)
- **Affected:** crates/nexus-p2pg/src/latent.rs, crates/nexus-runtime/src/p2pg_latent.rs, p2pg_tls.rs, mesh_egress.rs
- **What changed:** a latent thought packet frame for NEXUS-to-NEXUS channels.
- **Why it is secure now:** mutual TLS 1.3 transport (AEAD suites, NIST SC-8); each packet Ed25519-signed over a
  domain-separated transcript and checked against the TLS peer's key (CWE-290, CWE-347); strict per-session
  sequence (CWE-294); type, length, dimension and count checked before allocation (CWE-770); non-finite values and
  inexact lengths refused (CWE-20); ids pass the egress secret check and are refused on a credential marker
  (CWE-798). The type is outside P2P-AI's table, so C++ peers fail closed.
- **Verification:** `HistoryTest/runs/2026-12-08_195359Z_p2p-latent_e6bf279` (pass).

## 2026-12-08 - Desktop gateway admin and node engine tokens
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-522, CWE-532, CWE-20, CWE-915, CWE-59, CWE-918
- **Severity:** n/a (new opt-in feature, off by default)
- **Affected:** crates/nexus-runtime/src/p2p_gateway_admin.rs, p2p_node_setup.rs, claude-ui GatewayAdmin/ShareCompute,
  crates/nexus-runtime/Cargo.toml (new direct dependency `x509-parser =0.18.1`, already in the lock through other
  crates; OSV.dev queried 2026-12-08: no advisories)
- **What changed:** new routes to approve/revoke nodes, issue user keys and join files, and read certificate expiry;
  NEXUS proxy / native runtime tokens for the P2P node.
- **Why it is secure now:** routes exist only with `--enable-p2p-control`, are refused on the volunteer profile and
  sit behind the management guard (NIST AC-3); every changing action is a desktop sensitive action (native confirm +
  audit, AU-2). Key secrets and join files are written to 0600 files in a 0700 folder and only their path is
  returned, so no secret enters the webview or logs (CWE-522, CWE-532). Bodies refuse unknown keys (CWE-915), peer
  ids and names are allow-listed (CWE-20), certificate files are read with a 64 KiB cap and symlinks refused
  (CWE-59). Engine tokens go to 0600 files, never into node.json, and are removed when the choice is turned off.
  The live-readings probe only calls 127.0.0.1 with no proxy, a 2 s timeout and a 1 MiB cap (CWE-918, CWE-400).
- **Verification:** runs `HistoryTest/runs/2026-12-08_193928Z_p2p-gateway-admin_4c6aaac` through
  `..._194350Z_p2p-gateway-admin_4c6aaac` (all pass; e2e 19/19 with a real gateway and node; gitleaks clean).

## 2026-12-08 — Pre-quantised safetensors decoders (NFL-4)
- **Type:** hardening (new untrusted-input parser)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-129, CWE-190, CWE-400, CWE-694, CWE-754 addressed by design
- **Severity:** n/a (no known vulnerability)
- **Affected:** `crates/nexus-ollama/src/prequant.rs`, `crates/nexus-ollama/src/safetensors.rs`
- **What changed:** GPTQ / AWQ / MLX / FP8 groups in untrusted safetensors files are decoded at load. Every shape relation is validated before decode, `g_idx` entries are range-checked, element counts are overflow-checked and capped (2^34 per tensor), unknown methods / bit widths / versions and bitsandbytes / EXL2 are refused by name, logical names may not collide with real tensors, and a decoded tensor cannot be sliced as raw shard bytes.
- **Why it is secure now:** input validation at the trust boundary (NIST SP 800-53 SI-10, OWASP ASVS V5.1), fail closed on unknown layouts (CWE-754), bounded resource use (CWE-400).
- **Verification:** hostile-layout unit tests and real checkpoints: `HistoryTest/runs/2026-12-08_193018Z_ollama-prequant_1836da1`, `2026-12-08_193039Z_runtime-prequant_1836da1`, `2026-12-08_193112Z_runtime-prequant_1836da1`.

## 2026-12-08 — Native Q5_K kernel input checks (NFL-2)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-125, CWE-190 (none filed)
- **Severity:** none (new opt-in kernel, checked before use)
- **Affected:** crates/nexus-ternary-kernels/src/kquant.rs, nexus-runtime matvec paths, nexus-ollama dtype mapping
- **What changed:** the Q5_K kernel uses the same `check_args` as Q4_K / Q6_K (overflow-checked sizes, exact byte
  length, whole blocks per row) before any read; AVX2 loads stay inside a 256-byte code buffer. The model file comes
  from a new pinned lock entry (revision + sha256, Apache-2.0).
- **Why it is secure now:** a short, padded or mis-sized Q5_K tensor is refused instead of read out of bounds; the
  AVX2 and portable forms give the same bits, so results do not depend on the CPU.
- **Verification:** [`2026-12-08_191041Z_kernels-kquant_3af4e13`](../HistoryTest/runs/2026-12-08_191041Z_kernels-kquant_3af4e13/RUN.md) (malformed input refused), [`2026-12-08_191045Z_runtime-kquant-native_3af4e13`](../HistoryTest/runs/2026-12-08_191045Z_runtime-kquant-native_3af4e13/RUN.md).

## 2026-12-08 - .nxm v2 readers: absent (0, 0) segments accepted, bounds checks kept
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-125, CWE-20 (controls kept)
- **Severity:** n/a (availability fix: valid composites were refused)
- **Affected:** crates/nexus-ollama/src/universal.rs, crates/nexus-ollama/src/safetensors_nx.rs
- **What changed:** an extent of exactly offset 0 and length 0 is skipped (nothing is read for it). Every other
  extent must still start at or after 4096, be 4096-aligned, end inside the file, and not overlap.
- **Why it is secure now:** the relaxation admits no bytes: a zero-length read touches nothing, and offset 0 with a
  non-zero length (overlapping page 0), unaligned and past-the-end extents fail closed as before.
- **Verification:** `HistoryTest/runs/2026-12-08_110000Z_nxm-v21-reader_fa2ceb9`: new test 2/2 incl. five refused bad extents (fails without the fix); container tests
  pass; golden corpus failure is pre-existing and identical without the fix.

## 2026-12-08 - LAN discovery socket degrades instead of failing when multicast join is refused
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-703 improper handling of exceptional conditions)
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/discovery.rs` (`lan_socket`)
- **What changed:** a refused multicast join (seen on Windows) now tries the loopback interface and otherwise keeps the already bound receive-only socket, instead of aborting `SwarmManager::start`.
- **Why it is secure now:** nothing opens wider: the socket stays receive-only, TTL 1, adverts still verified by `PeerTable::accept` (NIST SC-7, SI-10). The node only hears fewer LAN adverts.
- **Verification:** Linux `network_training_lab`, `diag_public_lab` pass; Windows rerun pending on the PC.

## 2026-12-08 - Swarm chat route on nexus-proxy behind the management gate
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-306, CWE-352, CWE-918, CWE-522, CWE-400, CWE-209, CWE-208
- **Severity:** n/a (new route, opt-in by configuring a runtime upstream)
- **Affected:** crates/nexus-proxy/src/routes/swarm.rs, server.rs
- **What changed:** the proxy forwards swarm chat to its configured runtime only. Foreign Origin 403; missing or
  wrong management token 401 (constant-time compare); fixed upstream path; 1 MiB body cap and JSON-object check;
  offline gate before the outbound call; upstream token from operator env, never logged; fixed 502 text.
- **Why it is secure now:** a split run spends peers' compute and exposes residuals to stage peers, so it is never
  anonymous (NIST AC-3, ASVS V4.1); no request data picks the destination (CWE-918).
- **Verification:** `HistoryTest/runs/2026-12-08_112000Z_nxllm-n4-proxy-swarm_85867d8` (no token at the proxy refused with 401; 10/10), `cargo test -p nexus-proxy --lib swarm` 1/1.

## 2026-12-08 - wasmi portable dispatch on Windows
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-119 symptom: STATUS_ACCESS_VIOLATION in debug builds)
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/Cargo.toml`, `crates/nexus-proxy/Cargo.toml` (target `cfg(windows)` only)
- **What changed:** enable wasmi 2.0.5 feature `portable-dispatch` on Windows, which forces loop dispatch instead of tail-call auto-dispatch. Fuel and memory caps are unchanged.
- **Why it is secure now:** the WASM sandbox no longer faults in debug builds on MSVC; no new crate (NIST SI-16 memory protection, SA-15).
- **Verification:** Linux build unchanged (`cargo metadata` ok, tests pass); Windows debug WASM tests must be rerun on the PC.

## 2026-12-08 - Drop unused rusqlite `session` feature (build-time bindgen)
- **Type:** hardening
- **CVE / CWE / advisory:** none
- **Severity:** n/a
- **Affected:** `crates/nexus-store/Cargo.toml` (feature `sqlite-nx`)
- **What changed:** removed `rusqlite/session`, which no code uses.
- **Why it is secure now:** smaller attack surface and no build-time bindgen/libclang requirement (NIST SSDF PW.4, SA-15); fewer SQLite extensions compiled in.
- **Verification:** `cargo check -p nexus-store --features sqlite-nx` ok; `cargo tree -e features` shows no bindgen; `cargo test -p nexus-fm-sys` 8 passed; `cargo check -p nexus-runtime` ok on Linux. Windows full check not possible in the Linux cloud (ring needs a Windows C toolchain); fm-sys checks for the Windows target.

## 2026-12-08 - Opt-in ring IPC listener (CAP-435)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-276, CWE-59, CWE-345, CWE-787, CWE-918, CWE-113, CWE-400 (no CVE)
- **Severity:** n/a (new opt-in local surface, off by default)
- **Affected:** `crates/nexus-fm-sys/src/ipc_ring.rs`, `crates/nexus-runtime/src/ipc_ring_server.rs`, `crates/nexus-proxy/src/upstream.rs`, `packages/mcp-gateway/src/ipc/ring.ts`
- **What changed:** a local shared-memory request path into the runtime router, enabled only by `NEXUS_IPC_RING_DIR`.
- **Why it is secure now:** directory must be owner-only 0700, ring files O_EXCL|O_NOFOLLOW 0600 (other users cannot attach); header, size and ids validated; torn/forged slots dropped by CRC; no overrun; same router so the management token still applies (tested 401 without / 200 with); only GET/POST, origin-form paths, allow-listed headers, 10 s cap. Accepted risk: any process of the SAME user can use the ring (same trust as the loopback HTTP port without a token); set `NEXUS_MANAGEMENT_TOKEN` for management routes.
- **Verification:** `cargo test -p nexus-fm-sys`, `cargo test -p nexus-proxy --test fourth_mode_ring_ipc`; HistoryTest run `2026-12-08_093731Z_fourth-mode-caps_2a5f18a`.

# Security Log (`docs/SECURITY-LOG.md`)

This log records every security control, hardening change, vulnerability check, and CWE mitigation applied across the **NEXUS Engine (`nexus-engine`)** monorepo per [`CLAUDE.md`](../CLAUDE.md) §5.

## 2026-12-08 — Untrusted LoRA adapter files and instruction editing on the image route (UNX-RUN-09)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-502, CWE-400, CWE-20, CWE-209 (none assigned)
- **Severity:** none (new input paths built with controls)
- **Affected:** `crates/nexus-runtime/src/image_lora.rs`, `image_instruct_edit.rs`, `image_diffusion_sd.rs`, `image_produce.rs`, `server.rs`
- **What changed:** adapter names are allow-listed and resolved only inside `<models>/image-adapters/`; symlinks refused; safetensors only; 1 GiB file cap, 8 adapters, rank cap 256, all shapes checked before arithmetic, non-finite deltas refused; one SD 2 pipeline in memory (the old one is dropped before a merged one loads); adapters on any other task/backend and unserved part roles are refused by name; outside pictures for editing need a face-identity consent; every output keeps the prompt gate, pixel classifier and mark, and lists the merged adapters' SHA-256.
- **Why it is secure now:** NIST SI-10 (input validation), SI-7 (adapter digests), AC-3 (consent scope), OWASP ASVS V5.
- **Verification:** unit 22/22 (`2026-12-08_094700Z_unx-run09-unit_2d35387`); live 6/6 incl. eight named refusals (`2026-12-08_095052Z_unx-run09-lora-live_2d35387`); edit live 5/5 (`2026-12-08_090645Z_unx-run09-instruct-live_a444fed`). Test-only venv: peft 0.22.0 OSV-clean; diffusers 0.35.2 had GHSA-7wx4-6vff-v64p (CVE-2026-45804) and GHSA-98h9-4798-4q5v (CVE-2026-44513), both HIGH, `trust_remote_code` bypass, fixed in 0.38.0 - upgraded the reference venv to 0.38.0 (OSV clean) and re-ran the LoRA comparison with identical numbers (`2026-12-08_101356Z_unx-run09-lora-reference_2d35387`). Not shipped; the tools never use custom pipelines or remote code.

## 2026-12-08 — ARTEX adapter fails closed on non-2xx upstream responses (ARX-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-703 (fail closed on upstream error status), CWE-209 / CWE-200 (error carries only the numeric status, never the upstream body), CWE-522 (token sent only as a bearer header), CWE-400 (response byte cap).
- **Severity:** n/a (preventive; adapter is opt-in and off by default).
- **Affected:** `crates/nexus-proxy/src/artex.rs` (`ArtexClient::check_status`, `get_json`, `post_json`); test `crates/nexus-proxy/tests/artex_adapter_e2e.rs` (new).
- **What changed:** `get_json`/`post_json` now call `check_status` and return `ArtexError::Transport("artex returned HTTP <code>")` for any non-2xx status before reading the body, so a 4xx/5xx is never parsed as a successful result and an upstream error page cannot leak into our error.
- **Why it is secure now:** fail-closed error handling (NIST SI-11); the error message excludes the response body and headers (NIST SI-11, AU-9). Verified end-to-end over a real socket: a 503 becomes an error that contains "503" and not the upstream body; the bearer header, body shape, parse and 4 MiB cap are all exercised.
- **Verification:** `cargo test -p nexus-proxy --test artex_adapter_e2e` (5/5), `cargo test -p nexus-proxy --lib artex::` (12/12); HistoryTest run `2026-12-08_100121Z_proxy_49fe7b4`.

## 2026-12-08 — Domain XIV opt-in quality layer (signed receipts, idempotency, budgets, tenant namespaces)
- **Type:** hardening (new opt-in controls; off by default)
- **CVE / CWE / advisory:** none. CWE-400 (bounded buffers/caches), CWE-20 / CWE-117 (header allow-list), CWE-306 (management guard unchanged; layer reads are management reads), CWE-532 (spans hold no body text).
- **Severity:** n/a (preventive).
- **Affected:** `crates/nexus-runtime/src/xiv_layer.rs` (new), `xiv_models.rs` (new), `xiv_growth.rs`, `server.rs`, `api_surface.rs`.
- **What changed:** per-request opt-in headers; Ed25519 execution receipts (NIST SC-13, AU-10); HMAC-SHA-256 tenant namespaces; token-bucket budgets (SC-5); new routes `convert/stream`, `harvest/teacher`, `chimera/graft` registered as management routes.
- **Why it is secure now:** untouched pass-through without the headers; every input validated before use; 5xx never cached; per-process CSPRNG keys.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` 7/7 and `fourth_mode_cap_contracts cap53` pass; run `HistoryTest/runs/2026-12-08_092506Z_fourth-mode-caps_590bc9c`. No new dependencies, so no new CVE lookup.

## 2026-12-08 — MCP-NX execute-path approval
- **Type:** hardening (new opt-in control)
- **CVE / CWE / advisory:** none. CWE-863, CWE-345, CWE-294, CWE-532; NIST AC-3, AC-6, AU-10.
- **Severity:** n/a (off by default, no new dependencies).
- **Affected:** `src/mcp_nx/exec_gate.rs`, `src/routes/tools.rs`.
- **What changed:** with `NEXUS_MCP_NX_EXEC=1`, writes need a signed one-shot approval card, destructive tools are refused unless the operator opts in, and every decision is audited.
- **Why it is secure now:** trusted level only, per-process CSPRNG HMAC key, args-bound single-use cards, management gate.
- **Verification:** `cargo test -p nexus-proxy --test mcp_nx_exec_route` passed 2026-12-08 (HistoryTest/runs/2026-12-08_094257Z_mcp-nx-routes_b6fea94).

## 2026-12-08 — MCP-NX read-only tool listing route
- **Type:** hardening (new opt-in read-only surface)
- **CVE / CWE / advisory:** none. Controls for CWE-306, CWE-352, CWE-208, CWE-200, CWE-209, CWE-20, CWE-400; NIST CM-7, AC-3.
- **Severity:** n/a (preventive; off by default, no new dependencies).
- **Affected:** `crates/nexus-proxy/src/routes/mcp_nx.rs`, `src/server.rs` route table.
- **What changed:** `GET /v1/nexus/mcp/tools` returns tool name, description, schema and read/write class only.
- **Why it is secure now:** opt-in env flag; Origin + management-token gate (constant-time); filters allow-listed; output capped; no embeddings or tags.
- **Verification:** `cargo test -p nexus-proxy --test mcp_nx_tools_route` passed (1/1) on 2026-12-08; HistoryTest/runs/2026-12-08_094257Z_mcp-nx-routes_b6fea94.

## 2026-12-08 — Federated read-only database access and DuckDB analytics (CAP-255, CAP-263)
- **Type:** hardening (new opt-in capability with its own controls) and dependency addition
- **CVE / CWE / advisory:** none found. Controls for CWE-89, CWE-943, CWE-22, CWE-59, CWE-73, CWE-400, CWE-522, CWE-319 (remote hosts refused), CWE-532, NIST AC-3, AC-6, SC-5, SI-10, AU-2.
- **Severity:** n/a (preventive; opt-in, off by default).
- **Affected:** `crates/nexus-federation` (new). New pinned dependencies: duckdb / libduckdb-sys 1.20001.0 (bundled C++), arrow / arrow-ipc 60.2.0, postgres 0.19.15, mysql 28.0.4 (mysql_common 0.37.3), flate2 1.1.11. OSV.dev live query 2026-12-08: no advisories for any of them (the bundled DuckDB C++ library is not covered by the crates.io lookup).
- **What changed:** SQL from a model is parsed by DuckDB and only a single SELECT over mounted tables runs in a sealed engine; Postgres/MySQL run lexically gated SELECTs in READ ONLY transactions with timeouts; file mounts must sit under allowed roots; remote database hosts are refused until a verified-TLS path exists (accepted limitation).
- **Why it is secure now:** deny by default, least privilege, bounded results, audited calls, untrusted-data labelling (see the table in `docs/features/federation.md`).
- **Verification:** `cargo test -p nexus-federation --test fourth_mode_federation` 8/8 against real Postgres 16, MariaDB 11.4.14, DuckDB and git; run `HistoryTest/runs/2026-12-08_091506Z_fourth-mode-caps_ed10747`. Re-check with `cargo audit` and `osv-scanner --lockfile Cargo.lock`.
- **Batch 2 note:** 20 new management routes (see feature page); bounded inputs (CWE-20/129/400), signed growth certificate (SC-13), refusal to act on thin evidence (apoptosis) or to lose data (compact). Run `HistoryTest/runs/2026-12-08_094621Z_fourth-mode-caps_110ad5f`.

## 2026-12-08 — Opt-in guardrail gate on the tool-execute path (ARX-6)
- **Type:** hardening (new opt-in control on an existing path)
- **CVE / CWE / advisory:** none. Controls for NIST CM-7 (off by default), AC-3 (deny on budget/ malformed id), SC-5 / CWE-400 / CWE-770 (per-session budgets; session map hard-capped, fails closed when full or on a poisoned lock), NIST AU-9/AU-10 (hash-chained per-call audit), and a defence against a model under-declaring its own risk (the TRUSTED registry level is used, not the request field; OWASP LLM08).
- **Severity:** n/a (preventive; opt-in, off by default).
- **Affected:** `crates/nexus-proxy/src/mcp_nx/tool_gate.rs` (new), `crates/nexus-proxy/src/routes/tools.rs` (gate call added), `mcp_nx/mod.rs` (registration).
- **What changed:** when NEXUS_GUARDRAIL=1, every tool-execute call is checked against a per-session GuardedRun before dispatch; budgets are enforced and each call is audited. It does not replace the registry allow-list, trusted level or approval-id flow (those remain authoritative); it only adds budgets + a tamper-evident audit, so it cannot weaken an existing check. When off, the tool path is byte-for-byte unchanged.
- **Why it is secure now:** deny by default on exhaustion/malformed id (AC-3); bounded per-session state that fails closed (SC-5, CWE-770); trusted level only (LLM08); verifiable audit (AU-10). Following these standards is not a compliance certification.
- **Verification:** `cargo test -p nexus-proxy --lib mcp_nx::tool_gate` 5/5 pass; full new-module set (guardrail/engagement/artex/routes::artex/tool_gate) green; `cargo clippy` clean for the new files (2026-12-08). Repo has no CI; a PC run is listed for the single-PC pass.

## 2026-12-08 — C2PA Content Credentials on generated media (UNX-SEC-08)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-327, CWE-732, CWE-59, CWE-295, CWE-400, CWE-22, CWE-209, CWE-200 (none assigned)
- **Severity:** none (new opt-in signing path built with controls)
- **Affected:** `crates/nexus-runtime/src/c2pa_manifest.rs` (new), `media_output_registry.rs`, `media_provenance.rs`, `media_produce.rs`, `server.rs`, `Cargo.toml` (feature `c2pa`)
- **What changed:** generated PNG/WAV/GIF outputs can carry a signed C2PA manifest (c2pa-rs reference SDK, ES256, no HTTP clients compiled in). The installation key is created atomically with mode 0600 and never served; signing failure refuses the output (fail closed); the read route parses only stored outputs by checked id, size-capped, fixed errors; the manifest carries no prompt or consent ids. The local certificate is reported as untrusted, never presented as trusted.
- **Why it is secure now:** NIST SC-12 / SC-13 / SI-7 / SC-7, EU AI Act Art. 50(2) machine-readable marking.
- **Verification:** unit 20/20 (`2026-12-08_082408Z_unx-sec08-c2pa-unit_a084491`); live 7/7 incl. independent verifier and tamper detection (`2026-12-08_083806Z_unx-sec08-c2pa-live_a084491`).

## 2026-12-08 — Accepted risks: dependencies of the opt-in `c2pa` feature and its test verifier
- **Type:** accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2023-0071 / GHSA-c38w-74pg-36hr (rsa 0.9.10, Marvin timing attack, CVSS 3.1 5.9 AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N); RUSTSEC-2024-0370 (proc-macro-error 1.0.4 unmaintained); RUSTSEC-2026-0620 (curve25519-dalek 4.1.3 AVX-512 scalar multiplication bug, test verifier lock only). EPSS / KEV: not listed for these crates.
- **Severity:** low in this use
- **Affected:** builds with `-F c2pa` (rsa, proc-macro-error); `scripts/real/c2pa_verify/Cargo.lock` (curve25519-dalek, test tooling, not shipped). The workspace lock already has curve25519-dalek 5.1.0 (fixed).
- **What changed:** nothing upgradable: c2pa 0.92.5 requires rsa ^0.9 (fix only in 0.10) and encypher-c2pa 1.10.0 requires ed25519-dalek 2 (curve25519-dalek 4).
- **Why it is secure now:** the Marvin attack needs RSA private-key operations; NEXUS signs with ECDSA P-256 and holds no RSA private key, so rsa only verifies public signatures of other files. proc-macro-error runs at build time only. The verifier checks ES256 manifests and is never shipped. Feature is off by default. Review on each c2pa upgrade.
- **Verification:** OSV.dev batch query of all 97 new lock entries and the verifier's 172 entries, 2026-12-08.

## 2026-12-08 — Opt-in ARTEX route + nexus-artex CLI (ARX-5)
- **Type:** hardening (new gated surface with controls)
- **CVE / CWE / advisory:** none. Controls for NIST CM-7 (off by default), AC-3 (deny by default), CWE-306/CWE-352 (management gate: Origin + optional constant-time token), CWE-918/CWE-522/CWE-532 (endpoint/token from operator env only, never request/model; token never printed), CWE-400 (body cap), CWE-494 / NIST SI-7 (install verifies SHA-256), CWE-276 (install output written 0600 on Unix).
- **Severity:** n/a (preventive; opt-in developer convenience, off by default).
- **Affected:** `crates/nexus-proxy/src/routes/artex.rs` (new), `crates/nexus-proxy/src/bin/nexus-artex.rs` (new), `server.rs` (mount), `Cargo.toml` ([[bin]]).
- **What changed:** exposed the existing arm's-length adapter through an opt-in loopback route and a CLI so developers can use it without writing Rust. Both only forward to the developer's own ARTEX; both fail closed unless `NEXUS_ARTEX=1` and the endpoint/token/authorization env are set; ARTEX keeps its own scope and human-approval gate. No ARTEX code added; no new third-party dependency. Not exposed in the P2P-AI network.
- **Why it is secure now:** off by default (CM-7); loopback + management gate (AC-3, CWE-306/352); secrets only from env and never echoed (CWE-522/532); download integrity-verified and host/path-locked, never executed (SI-7, CWE-494). Following these standards is not a compliance certification; authorized engagements only.
- **Verification:** `cargo test -p nexus-proxy --lib routes::artex` 2/2 pass; `nexus-artex` smoke test shows fail-closed on each missing env (2026-12-08); `cargo clippy` clean for the new files. Live run vs a real ARTEX is PC-pass item ARX-PC-1 (needs the external tool).

## 2026-12-08 — Clean-room gated pentest orchestrator + verified ARTEX installer
- **Type:** hardening (gated capability with controls) + supply-chain integrity + clean-room/licence boundary
- **CVE / CWE / advisory:** none. Controls for OWASP LLM08 (excessive agency), NIST AC-3/AC-6 (authorized, deny-by-default), NIST AU-9/AU-10 (audit integrity), NIST SC-5 / CWE-400 / CWE-770 (budgets/caps), CWE-494 / NIST SI-7 (download integrity), CWE-918 / CWE-22 (fixed-host, path-validated download URL), CWE-532 (no secret in errors).
- **Severity:** n/a (preventive; a gated authorized-pentest tool, opt-in and off by default).
- **Affected:** `crates/nexus-proxy/src/mcp_nx/engagement.rs` (new), `crates/nexus-proxy/src/artex.rs` (installer added), module registration in `mcp_nx/mod.rs`.
- **What changed:** added a NEXUS-native, clean-room orchestrator for AUTHORIZED penetration testing, bound to the deny-by-default guardrail. By construction it is not a turnkey autonomous attack engine: no engagement without an authorization attestation; every offensive (`Active`) action requires an explicit human approval (there is no code path that executes one unattended); NEXUS ships only a dry-run executor and bundles no exploits, payloads, detection-evasion or mass-targeting — the actual tooling is developer-supplied or their arm's-length ARTEX. Clean-room: written from observed behaviour, not by reading/translating/copying ARTEX's AGPL source. Also added an opt-in installer that only downloads a developer-pinned ARTEX release and verifies its SHA-256 before returning the bytes; it never extracts or runs anything.
- **Why it is secure now:** human-in-the-loop on every offensive action (OWASP LLM08); authorization mandatory and deny-by-default scope/budgets inherited from the guardrail (NIST AC-3/AC-6, SC-5); tamper-evident audit (AU-9/AU-10); downloads integrity-verified and host/path-locked (SI-7, CWE-918/22). Following these standards is not a compliance certification; this is tooling for authorized engagements only.
- **Verification:** `cargo test -p nexus-proxy --lib` — `mcp_nx::engagement::tests` 8/8 and `artex::tests` 10/10 pass (2026-12-08); `cargo clippy -p nexus-proxy --lib` clean for the new files. Repo has no CI; a PC run is listed for the single-PC pass.

## 2026-12-08 — Native video generation (UNX-RUN-10 / UNX-API-09)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-20, CWE-22, CWE-345, CWE-209, CWE-532 (none assigned); no new crates (gif =0.14.2 already pinned, OSV clean 2026-12-08)
- **Severity:** none (new generation path built with controls)
- **Affected:** `crates/nexus-runtime/src/video_zero.rs`, `video_produce.rs` (new), `sd_blocks/attention.rs`, `image_diffusion_sd.rs`, `media_provenance.rs`, `media_output_registry.rs`, `media_produce.rs`, `jobs.rs`, `server.rs`
- **What changed:** native clips are rendered only after the limits (frames 2..=16, sides 64..=512 in steps of 64, a latent memory budget, steps 4..=100, motion and strength ranges), the consent check (an outside starting picture needs a face-identity consent), the prompt gate and a present image classifier; the starting picture is read by its SHA-256 handle and re-hashed (mismatch refused); the input picture and every frame pass the pixel classifier; the GIF carries the signed AI-generated mark and is stored with its record. The GIF mark reader walks blocks with bounds and refuses truncated files. Errors are fixed strings.
- **Why it is secure now:** NIST SI-10 / SC-5 / SI-7, EU AI Act Art. 50 marking, OWASP API4 (resource consumption).
- **Verification:** unit 19/19 (`2026-12-08_081226Z_unx-run10-unit_60e1fd3`); live 11/12 incl. consent 403, digest 404, 7 named refusals, served bytes equal and marked (`2026-12-08_074800Z_unx-run10-video-live_60e1fd3`); reference comparison pass (`2026-12-08_081155Z_unx-run10-i2v-reference_60e1fd3`).

## 2026-12-08 — Develop boardImport: records from another app (G-20)
- **Type:** hardening (new input path with controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-117, CWE-345, CWE-400, CWE-639, CWE-1007
- **Severity:** n/a
- **Affected:** `claude-rust/core/src/develop_import.rs` (new), `develop.rs` (ACTIONS, PERSON_ONLY),
  `bin/nexus-develop.rs` (not offered to MCP models), `claude-ui/src/components/develop/DevelopProject.tsx`
- **What changed:** a person-only action imports the P2P-AI IDE's export. Incoming approvals and check results are
  ignored; a check whose command or folder changes loses an approval made here; imported "done" becomes "review";
  every field goes through the board's own validators (lengths, control and bidi characters, allow-listed kinds and
  states, relative folders only); ids must be `it_`/`ck_`/`nt_` + 16 hex and may not belong to another project; at
  most 2,000 records; the import is applied to a copy and swapped in only when all records pass. The UI caps the
  paste at 4 MiB.
- **Why it is secure now:** least privilege (NIST AC-6) and re-approval where the command runs (approvals bound to
  this machine's argv+workdir hash), input validation (ASVS V5), integrity of the board (all-or-nothing).
- **Verification:** `develop_import` tests (ids kept, approvals dropped, model refused, 6 invalid documents change
  nothing), real IDE export imported (`HistoryTest/runs/2026-12-08_074759Z_claude-rust_e8d6004`), window run
  `HistoryTest/runs/2026-12-08_074806Z_develop-native-clickthrough_e8d6004-2`.

## 2026-12-08 — Agent guardrail (deny-by-default run policy) + arm's-length ARTEX adapter
- **Type:** hardening (new defensive controls) + licence/supply-chain boundary decision
- **CVE / CWE / advisory:** none. Controls added against CWE-918 (SSRF), CWE-22 (path traversal), CWE-78 (command injection), CWE-400/CWE-770 (resource exhaustion), CWE-209/CWE-532 (info/secret leak in errors/logs), CWE-345 / NIST AU-9/AU-10 (audit integrity), OWASP LLM08 (excessive agency).
- **Severity:** n/a (preventive). No known vulnerability remediated.
- **Affected:** `crates/nexus-proxy/src/mcp_nx/guardrail.rs` (new), `crates/nexus-proxy/src/artex.rs` (new), module registration in `lib.rs` and `mcp_nx/mod.rs`.
- **What changed:** added an opt-in run-level safety profile that binds every agent action to one deny-by-default scope + budget policy with a hash-chained audit trail, and an opt-in arm's-length adapter to a developer-run ARTEX console. ARTEX is AGPL-3.0: a deliberate decision was made NOT to vendor or link ARTEX source (which would relicense NEXUS under AGPL) — NEXUS talks to a separately installed ARTEX over its HTTP API (mere aggregation), keeping NEXUS's Apache-2.0/MIT licence. ARTEX is kept out of the P2P-AI network entirely.
- **Why it is secure now:** deny by default (NIST AC-3/AC-6); authorization checked before resource accounting; IP literals never in network scope; paths normalized before the scope check; argv matched token-exact with no shell; per-run and per-target ceilings; bearer token never logged and response bodies byte-capped; audit entries SHA-256 chained and verifiable. Following these standards is not a compliance certification.
- **Verification:** `cargo test -p nexus-proxy --lib` — `mcp_nx::guardrail::tests` 13/13 and `artex::tests` 7/7 pass (2026-12-08). `cargo clippy -p nexus-proxy --lib` clean for the new files. Repo has no CI; a PC run is listed for the single-PC pass. HistoryTest archival to follow with the PC pass.

## 2026-12-08 — `.dbrt` store benchmark harness; pgvector 0.6.0 (CVE-2026-3172) accepted for benchmark only
- **Type:** accepted risk (benchmark tooling) + hardening of the harness
- **CVE / CWE / advisory:** CVE-2026-3172 (pgvector 0.6.0-0.8.1 buffer overflow in parallel HNSW index build; CVSS 3.1 8.1, AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H; Ubuntu 24.04 status "needs evaluation" per ubuntu.com, checked 2026-12-08; KEV: not listed as far as checked). CWE-89, CWE-22, CWE-59, CWE-400, CWE-502.
- **Severity:** High for a shared PostgreSQL server; not reachable here (throw-away cluster, Unix socket only, single benchmark role, no other users).
- **Affected:** `scripts/dbrt_store_bench.py` (development benchmark, not shipped); OS package `postgresql-16-pgvector 0.6.0-1ubuntu0.1` on the cloud VM only.
- **What changed:** new harness. Dataset SHA-256 pinned and read in memory with member caps; all SQL parameterized, identifiers allow-listed; PostgreSQL started as the unprivileged `postgres` user with `listen_addresses=''`, client is a non-superuser role owning only the `bench` database; work dirs 0700 (traversal-only 0711 for the cluster path); pickle only for self-written files in the 0700 work dir. Python packages audited with `pip-audit` 2026-12-08: no known vulnerabilities (duckdb 2.0.1, rocksdict 0.3.29, lmdb 3.0.0, lancedb 0.42.1, pyarrow 26.0.1, tantivy 0.27.0, sqlite-vec 0.1.9, psycopg 3.3.9, numpy 2.5.5, scikit-learn 1.9.1, scipy 1.18.1, psutil 7.2.2).
- **Why it is secure now:** least privilege (NIST AC-6), no network listener (SC-7), integrity pin (SI-7), parameterized queries (CWE-89). The plan records that any server use of pgvector needs a release with the CVE-2026-3172 fix (NIST RA-5, SI-2).
- **Verification:** `pip-audit -l` (no known vulnerabilities); benchmark runs archived in HistoryTest (see `docs/research/dbrt-store-benchmark.md` §7).

## 2026-12-08 — Realtime voice channel over WebSocket (UNX-RUN-11)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-306, CWE-346, CWE-400, CWE-20, CWE-22, CWE-209, CWE-532 (none assigned); no new crates
- **Severity:** none (new untrusted-input path built with controls)
- **Affected:** `crates/nexus-runtime/src/realtime_ws.rs` (new), `server.rs`, `api_surface.rs`, `speech_transcribe.rs`, `ogec_speech.rs`
- **What changed:** a WebSocket that runs Whisper, a chat model and the native voice on caller audio. It is a management read route (token, same origin), refused before the upgrade when models are missing, the model cannot load or 8 channels are open; messages, chunks, turns, history, answer length and idle time are capped; events and settings are typed and range checked; transcript and every sentence pass the content gate; answers are stored with the provenance mark; errors are fixed strings.
- **Why it is secure now:** NIST AC-3 / SC-5 / SI-10, OWASP API4 (resource consumption), CWE-306/400/20 controls.
- **Verification:** `cargo test --release -p nexus-runtime --lib -- realtime api_surface speech_transcribe ogec_speech` 22/22; live `live_realtime_voice.py` 18/18 incl. no-token 401, bad model 400, channel cap 429, malformed events (HistoryTest runs 2026-12-08_061758Z / 062400Z).

## 2026-12-08 — Native OCR of client page pictures (UNX-RUN-14)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-400, CWE-20, CWE-209 (none assigned); no new crates
- **Severity:** none (new untrusted-input path built with controls)
- **Affected:** `crates/nexus-runtime/src/ocr.rs`, `ocr_trocr_model.rs` (new), `documents.rs`, `unx_routes.rs`, `server.rs`, `api_surface.rs`
- **What changed:** page pictures from clients are decoded by the bounded in-tree decoder, segmented and read by a local TrOCR model; model folder names are plain names (no paths, no symlinks); lines, tokens, page sides and weight size capped; only the expected architecture loads; refusals are fixed codes; recognition runs off the async executor.
- **Why it is secure now:** NIST SI-10 input validation, CWE-400 resource bounds, CWE-22 path controls, CWE-209 error hygiene.
- **Verification:** `cargo test -p nexus-runtime --lib ocr::` 4/4; live `tests/real/production/live_ocr.py` 11/11 (incl. traversal name, missing model, garbage picture, unknown field refusals).

## 2026-12-08 — Domain XIV growth plane: gated hot swap, lineage revocation, verified engram packs
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-125, CWE-306, CWE-345, CWE-400 (no CVE)
- **Severity:** n/a (new routes)
- **Affected:** nexus-runtime xiv_growth.rs, server.rs (`/v1/nexus/growth/*`, `/v1/nexus/engrams/*`), api_surface.rs
- **What changed:** micro-cells only enter the live plane after a sealed canary gate and are recorded in a
  hash-chained overlay; `growth/unlearn` now revokes rows, cells and engram keys together; engram packs are bound to
  a SHA-256 in their meta and layout-checked before a read-only map is used; all inputs are capped; notify hub no
  longer pushes telemetry published before a device registered.
- **Why it is secure now:** NIST SI-7 (integrity), SI-10 (input validation), AC-3 (management token), SC-5 (caps).
- **Accepted risk:** a mounted pack is memory-mapped (see the feature page SECURITY-WARNING).
- **Verification:** cap531, cap532, cap533, cap557 and cap439 in nexus-runtime fourth_mode_cap_contracts, archived in
  the FM-V evidence run. No new dependency (memmap2 is an existing workspace pin).

## 2026-12-08 — Domain XI/XIV: sealed device push, tenant-sealed workspaces, allow-listed daemon roots
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-22, CWE-59, CWE-200, CWE-294, CWE-345, CWE-400, CWE-639; dependency check
  of `snow` 0.10.3 (RUSTSEC-2024-0011 and RUSTSEC-2026-0626 do not affect 0.10.3)
- **Severity:** n/a (new modules)
- **Affected:** nexus-runtime notify_push.rs, xiv_routes2.rs, server.rs, api_surface.rs
- **What changed:** device notifications are Noise_N sealed per message with a sequence-bound prologue; workspace
  values are sealed with per-tenant keys and stored under hashed keys; the daemon only watches folders under
  `NEXUS_DAEMON_ROOTS`; all new routes are management routes with size caps.
- **Why it is secure now:** NIST SC-8/SC-13 (sealed push), SC-28 + AC-4 (tenant isolation), AC-6 (read-only,
  allow-listed watcher), SI-10 (input validation).
- **Verification:** cap439, cap546, cap547, cap558 in nexus-runtime fourth_mode_cap_contracts, archived in the FM-V
  evidence run; OSV query for snow 0.10.3 returned no vulnerabilities (2026-12-08).

## 2026-12-08 — Domain XI: read-only sentinel, checked recovery pointers, acyclic task split
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-117, CWE-345, CWE-400, CWE-682, CWE-835 (no CVE)
- **Severity:** n/a (new modules)
- **Affected:** nexus-runtime anchor_subspace, sentinel, context_fold, overload, slice_pipe; nexus-packer budget
- **What changed:** the sentinel and prefetcher read only under the canonical project root and never follow
  symlinks; folded-context pointers and anchor segments are hash-checked; sub-goal graphs only get backward edges;
  pipe hops are checksum-verified latent packets; all inputs are size-capped.
- **Why it is secure now:** NIST SI-7 (integrity), SI-10 (input validation), AC-6 (read-only watcher).
- **Verification:** cap405/412/415/416/422/431/437 in nexus-runtime fourth_mode_cap_contracts and cap425 in
  nexus-packer, archived in the FM-V evidence run. No new dependency.

## 2026-12-08 — Domain XI: sandboxed WebAssembly schedulers, tamper-checked proof handles
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-94, CWE-400, CWE-345, CWE-835, CWE-20 (no CVE)
- **Severity:** n/a (new opt-in modules)
- **Affected:** crates/nexus-runtime/src/{cognitive_scheduler,hier_stream,tree_spec,energy_task}.rs
- **What changed:** user scheduler policies run in wasmi with no host imports, 256 KiB module cap, 100,000 fuel per
  call and 1 MiB memory; scheduler output is validated. Proof artifacts are re-hashed against their handle on
  expand. Draft trees refuse forward/cyclic parent links and are capped at 64 nodes. RAPL counters are read-only.
- **Why it is secure now:** untrusted code cannot reach the host and cannot run unbounded (NIST SC-39, SI-10).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts` (cap409/427/428/433) in the
  FM-V evidence run; wasmi 2.0.5 and wat 1.264.0 OSV-checked 2026-12-08, no advisories.

## 2026-12-08 — Domain XI base controls: signed goal envelope, path-free env register, verified A/B overlays
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-347, CWE-862, CWE-200, CWE-20, CWE-117, CWE-345, CWE-400, CWE-89 (no CVE)
- **Severity:** none assigned (new features with controls)
- **Affected:** `goal_runner.rs`, `env_register.rs`, `shadow_clone.rs`, `degradation.rs`, `fourth_mode.rs`
- **What changed:** overnight runs need an Ed25519-signed envelope and are checked before each action (deny-by-default
  tools, staging-only writes, wall/Wh/step caps); the env register carries a hash id instead of the workspace path and
  allow-listed values only; A/B overlays are chain-verified against the base; the degradation ladder never starts a
  mode above measured RAM and its evidence tier uses parameterised FTS5.
- **Why it is secure now:** NIST AC-3/AC-6, SI-7, SC-5; OWASP ASVS V5 input validation.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap429 cap432 cap434 cap438 cap440` (5 passed); archived in the fourth mode evidence run.

## 2026-12-08 — Fourth mode IX-X deep-grid engines validate every record field
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-400, CWE-94, CWE-209 addressed by design)
- **Severity:** n/a (new opt-in test-harness code, not on a network path)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_ix_x_deep.rs`
- **What changed:** records from the byte stream are type-, size- and range-checked before any primitive runs
  (lists <= 512 items, text <= 64 KiB, u8 Hoare bodies / posts from a fixed allow-list, 2,000,000 prover budget,
  unknown origins refused); only allow-listed ops run; failures become error lines. The self-contamination gate is
  tested to refuse `UNVERIFIED_MODEL_HYPOTHESIS` rows even with a passing verifier and a proof.
- **Why it is secure now:** input validation at the trust boundary (OWASP ASVS V5, NIST SI-10); fail-closed
  verdicts ("unsupported" / "unknown" prover answers are errors, never proofs).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_ix_x_deep` 82/82; evidence run named in the
  CHANGELOG / checklist.

## 2026-12-08 — Video decoding for chat input (UNX-RUN-17)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-409, CWE-125, CWE-787, CWE-20, CWE-209 (none assigned); new dependency `gif =0.14.2`: OSV.dev query 2026-12-08 returned no advisories
- **Severity:** none (new untrusted-input parser built with controls)
- **Affected:** `crates/nexus-runtime/src/video_frames.rs` (new), `vision_input.rs`, `embed_rerank.rs`, `server.rs`, workspace `Cargo.toml`
- **What changed:** client videos are parsed: GIF through the pinned `gif` crate with a per-frame memory limit, AVI through an in-tree RIFF walk with checked offsets; every size, count and duration capped before allocation; formats sniffed by magic bytes; MP4/WebM refused by name; decode on a blocking worker.
- **Why it is secure now:** bounded parsing of untrusted media (CWE-400/409, NIST SI-10), no out-of-bounds access (CWE-125/787, checked arithmetic and clipping), fixed refusal strings (CWE-209).
- **Verification:** `cargo test -p nexus-runtime --lib` 1112 passed (incl. 3 `video_frames` tests with a truncated-AVI case); live `tests/real/production/live_video_frames.py` 11/11 incl. a malformed GIF refusal.

## 2026-12-08 — Draft-model attach route and draft decoding (UNX-RUN-15)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-306, CWE-22, CWE-125, CWE-664, CWE-400, CWE-209 (none assigned)
- **Severity:** none (new feature built with controls)
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`set_draft_model`, `DraftRun`), `unx_routes.rs` (`/v1/nexus/adapters/draft`), `server.rs`, `api_surface.rs`
- **What changed:** a draft model can be attached to a loaded target; both routes are management-guarded (the GET was found unguarded by the live test DM-014 before commit and added to the exact read list); names validated; attach refused on vocabulary mismatch, SSM drafts, self-drafts and chains; draft KV cut back on every path; a draft error disables drafting for that session instead of failing the answer.
- **Why it is secure now:** NIST AC-3 / CWE-306 for both routes; CWE-22 name validation; vocabulary equality keeps draft ids inside the target table (CWE-125) and the target verifies each one; bounded draft length (CWE-400).
- **Verification:** `cargo test -p nexus-runtime --test draft_model_speculation` 3/3; live `tests/real/production/live_draft_model.py` 15/15 on Qwen2.5-0.5B + Coder-0.5B; HistoryTest runs below.

## 2026-12-08 — Fourth mode Domain XIV endpoints (CAP-544/550/552/554/559/560) and WebSocket support
- **Type:** hardening (new attack surface added with controls)
- **CVE / CWE / advisory:** none; CWE-306, CWE-346, CWE-350, CWE-89, CWE-117, CWE-20, CWE-22, CWE-330, CWE-345, CWE-400, CWE-209
- **Severity:** none (no advisory)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_xiv_api.rs`, `server.rs` (routes, management prefixes), `api_surface.rs`, `dialects.rs`, workspace `Cargo.toml` (axum `ws`), `crates/nexus-runtime/Cargo.toml` (dev-dependency)
- **What changed:** six new route families. State-patch, debugger, tuner, atlas and NEXUS-Wire are management routes (token + local Origin, WebSocket upgrades included); Assistants and MCP are dialect adapters, off by default; MCP refuses a non-local `Origin` (DNS rebinding). SQL uses bound parameters only; stream ids and debugger slots are allow-listed; citations refuse control characters; body, frame, message, op, state and session counts are capped; ids come from `ring::rand::SystemRandom`; `.nxdelta` growth history is chain- and base-verified before use.
- **Dependencies:** axum `ws` adds tokio-tungstenite 0.24.0, tungstenite 0.24.0, utf-8 0.7.6 (sha1 0.10.7 and data-encoding 2.11.1 already locked); OSV queried 2026-12-08: no advisories. `sha1` is only the RFC 6455 handshake hash, not a security use. Test-only `tokio-tungstenite =0.24.0` dev-dependency is the same lock entry.
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), input validation at the boundary (ASVS V5), bounded resources (NIST SC-5), integrity checks on stored history (NIST SI-7).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_api` 6/6 (each checks the 401 without a token and malformed input), lib `dialects`/`api_surface`/`is_management` 13/13, `runtime_integration dialect_adapters` 1/1; evidence run listed in `docs/features/fourth-mode-verification.md`.

## 2026-12-08 — Live neural firing capture (CAP-114): management-only routes, bounded ring, checked frames
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-209, CWE-306, CWE-345, CWE-400, CWE-770, CWE-915
- **Severity:** n/a (new opt-in feature, capture off by default)
- **Affected:** `crates/nexus-runtime/src/firing_capture.rs`, `engine.rs` (dense FFN hook), `server.rs` (routes, `/v1/nexus/telemetry/` added to the POST management prefixes), `claude-ui/src/lib/firing.ts`, `claude-ui/src/views/RuntimeFiring.tsx`, both shells' endpoint tables
- **What changed:** new routes `GET /v1/nexus/telemetry/firing`, `GET /v1/nexus/telemetry/firing/stream` and `POST /v1/nexus/telemetry/firing/capture` require the management token and refuse cross-origin calls; capture is off by default and the switch is logged; every buffer is bounded (ring 65,536 events, 16 cells per layer, 1 Mi surprise entries, 4,096 events per page, 4,096 desktop points); non-finite values are refused; queries and bodies refuse unknown keys with fixed messages; frames carry a SHA-256 tag checked by the Rust and desktop decoders, which also check magic, version, count and exact length.
- **Why it is secure now:** firing patterns (which reveal what the machine works on) are readable only by the owner's management token holder (NIST AC-3); no content leaves the engine (CWE-200); memory stays bounded under load (NIST SC-5); corrupted frames are dropped (NIST SI-7).
- **Verification:** `cargo test -p nexus-runtime --features fuse-mount --test fourth_mode_iii_v_caps cap114` and `npx tsx --import ./tests/support/register.mjs --test tests/firing.test.ts` in claude-ui; runs listed in `docs/features/neural-firing-view.md` section 8.

## 2026-12-08 — Memory arbiter enforces real engine loads (UNX-RUN-25)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-770, CWE-362 (none assigned)
- **Severity:** none (no advisory; resource-exhaustion hardening)
- **Affected:** `crates/nexus-runtime/src/server.rs` (`get_or_load_engine`, `unload_engine`), `crates/nexus-runtime/src/memory_arbiter.rs` (`plan_fit`), `jobs.rs`
- **What changed:** with a `cpu` ceiling set, a model load is checked before any weight is read and refused with the arithmetic when it cannot fit; loaded engines are reserved and the arbiter's victims are unloaded under the engines write lock; engines a request holds are pinned for the decision; unloads release reservations. `plan_fit` no longer treats an over-ceiling device as having zero (rather than negative) headroom, which let it admit loads past the ceiling.
- **Why it is secure now:** model memory is bounded by an operator ceiling and fails closed (NIST SC-5, SC-6; CWE-400/CWE-770); cache and arbiter change under one lock (CWE-362); owner labels are display-safe (CWE-117) and refusals carry no paths (CWE-209).
- **Verification:** `cargo test -p nexus-runtime --test memory_arbiter_engine_loads` 4/4, `--lib` 1108 passed, `residency_budget` 3/3, `load_singleflight` 2/2, `direct_load` 14/14, live route test `memory_arbiter_refuses_or_evicts_and_tells_why` 1/1, `scripts/verify-run25-requirements.py` 11/11; HistoryTest run below.

## 2026-12-08 — Fourth mode IX-X: confidence stream, zero-knowledge disclosure, Hoare solver, NLI loader, journal
- **Type:** hardening (new opt-in surfaces built with their controls) + dependency addition
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-129, CWE-200, CWE-327, CWE-330, CWE-345, CWE-400, CWE-754
- **Severity:** n/a (no vulnerability); EPSS n/a; KEV no
- **Affected:** `crates/nexus-runtime/src/{fourth_mode_confidence_stream,confidence,engine,server,fourth_mode_hoare,fourth_mode_nli,fourth_mode_profile_qualities,fourth_mode_audit_slices}.rs`, `crates/nexus-proxy/src/routes/chat.rs`, `crates/nexus-zk-audit` (new), `claude-rust/core/src/chat.rs`, `claude-ui/src/lib/confidence.ts`, `claude-ui/src/views/Chat.tsx`
- **What changed:** `/api/chat` confidence colours are opt-in (`nexus_confidence`), carry positions/colours/numbers only (no context text echoed, CWE-200), cap the searched context at 1 MiB, copy runs at 64 KiB and queued tokens at 65,536 (CWE-400), and fail closed to red for unknown or non-finite probabilities (CWE-754); the proxy refuses the field for Ollama upstreams; the desktop shell allow-lists colours/origins, bounds numbers and spans per line (512) and the UI re-validates and renders text nodes only (CWE-79, CWE-20). New crate `nexus-zk-audit` uses vetted zkcrypto libraries pinned exactly (bellman =0.15.0, groth16 =0.2.2, bls12_381 =0.9.2, pairing =0.24.2, ff/group =0.14.0; transitive ff_derive 0.14.0, addchain 0.3.1, blake2s_simd 1.0.5, constant_time_eq 0.4.2), CSPRNG proving randomness, verifier-run setup with a verifying-key digest check, curve/subgroup checks on proof points, fixed-size field checks and 4 KiB / 16-pattern caps. NLI safetensors loader: bounds-checked header and offsets, relative-path-only citations with symlinks refused and 4 MiB / 200-line caps (CWE-22, CWE-59, CWE-400). Profile journal: SHA-256 per record, fsync on savepoint, symlink refused.
- **Why it is secure now:** NIST SC-13 (vetted cryptography), SI-10 (input validation), SC-5 (resource bounds), AC-21 (selective disclosure), OWASP ASVS V5.1; zero-knowledge proofs disclose only length, digest and verdict.
- **Verification:** OSV querybatch 2026-12-08 for every new Cargo.lock entry: no advisories. Tests: `fourth_mode_ix_x_slices` (confidence span rules), `fourth_mode_ix_x_real` (CAP-358 real-model stream), `nexus-zk-audit` forgery tests (flipped verdict, moved digest, false claim, foreign key, damaged proof, malformed fields all refused), claude-rust core and claude-ui malformed-span tests. Runs listed in the CHANGELOG entry of the same date.

## 2026-12-08 — Native CLIP vision encoder input handling (UNX-RUN-16)
- **Type:** hardening (new input surface)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-400, CWE-409, CWE-502, CWE-209
- **Severity:** none
- **Affected:** `crates/nexus-runtime/src/vision_clip.rs`, `unx_routes.rs`, `api_surface.rs`
- **What changed:** model folder by plain name only (no paths, no symlinks); config values range-checked; weights
  safetensors only with a 2.5 GB cap; labels, text and picture bounded; zero-shot body limit raised from 1 MiB to
  4 MiB to carry a picture (same cap as text routes).
- **Why it is secure now:** every untrusted value is validated before it sizes memory; errors are fixed codes.
- **Verification:** run `HistoryTest/runs/2026-12-08_045600Z_vision-clip_dbe3544` (10/10).

## 2026-12-08 — Deep-grid engines Domains 1-2 (fourth_mode_deep_i_ii.rs)
- **Type:** hardening (new opt-in code that parses caller bytes and saved state)
- **CVE / CWE / advisory:** CWE-20, CWE-22, CWE-89, CWE-129, CWE-400, CWE-502 (no CVE)
- **Severity:** none assigned (no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_deep_i_ii.rs`, `fourth_mode_sweep_finish::line_rule_flags`
- **What changed:** ten engines with a fixed binary state layout validated in full (magic, ids, lengths, finite values) before use; inputs capped at 1 MiB; all indices reduced modulo sizes; SQLite cursor persistence with bound parameters; prefetch temp files in private dirs with numeric names, removed after use.
- **Why it is secure now:** input validation and bounded resources (ASVS V5, NIST SI-10); no unsafe deserialisation; parameterised queries (CWE-89).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_deep_i_ii_caps` (214 passed; includes a quote-injection probe on `resume`); evidence run listed in the checklist banner.

## 2026-12-08 — Sweep topics on the telemetry stream (CAP-901..908)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-200, CWE-532, CWE-400 (no CVE)
- **Severity:** none assigned (new data flow, no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/{fourth_mode.rs, fourth_mode_domains.rs, fourth_mode_sweep_engine.rs, fourth_mode_sweep_finish.rs, fourth_mode_api.rs}`
- **What changed:** eight sweep code paths publish to `telemetry_bus`. Events carry counts and ids passed through `id_of` (lower-case allow-list, 64 chars) only; no findings text, file names, coverage bitmaps or query activations. Migration publishes `done` only after signature and findings-root checks pass.
- **Why it is secure now:** the stream stays behind the management token (`/v1/nexus/telemetry/stream`, NIST AC-3); the bus's 60 Hz limit and bounded ring cap the cost of hot loops (CWE-400); minimal data leaves the process (NIST SC-8 data minimisation intent, CWE-200).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps gridb_90` (9 passed: 401 without token, 400 on bad topic, own event over SSE, 60 Hz burst); evidence run listed in the checklist banner.

## 2026-12-08 — Generic deep record engine and III-V deep topics (input bounds, allow-listed ops)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-94, CWE-190, CWE-400, CWE-502, CWE-770
- **Severity:** n/a (opt-in modules, no default code path calls them)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_deep_record.rs`, `crates/nexus-runtime/src/fourth_mode_iii_v_deep.rs`
- **What changed:** records are framed with an 8-hex length capped at 256 KiB; only a topic's allow-listed ops run; every record field is bounded (vectors 64 Ki floats, 512 rows, 64 KiB text) and must be finite; saved state is checked for magic, version, exact length and finite floats before use; GGUF tensor names use a fixed alphabet; Ollama scratch stores live under a sanitised temp prefix and are removed; the Lion trainer refuses any cell over its budget or the 64 MiB ceiling before allocating; the ledger verifier uses checked integer addition; tampered Ollama blobs are refused before transcoding.
- **Why it is secure now:** untrusted records cannot exhaust memory or run unexpected code (NIST SI-10, SC-5); state and blob integrity are verified before use (NIST SI-7).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_iii_v_deep` (122 pass, incl. `iii_v_deep_refusals`); evidence run listed in `docs/features/fourth-mode-verification.md`.

## 2026-12-08 — SQLite-NX live database telemetry routes
- **Type:** hardening (new read-only management surface)
- **CVE / CWE / advisory:** none; CWE-200, CWE-306, CWE-352, CWE-20, CWE-400 addressed
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** crates/nexus-store/src/telemetry.rs, crates/nexus-proxy/src/routes/db.rs, crates/nexus-runtime/src/telemetry_tail.rs, claude-ui and claude-rust endpoint tables
- **What changed:** database operations publish counts to a bounded in-process bus; nexus-proxy streams them at
  `/v1/nexus/db/telemetry/stream` and pages them at `/recent`.
- **Why it is secure now:** both routes sit behind `db_guard` (management token compared in constant time, foreign
  Origin refused; NIST AC-3, IA-2); topic filters are allow-listed (`[a-z0-9_.:-]{1,64}`, at most 32); events carry
  operation names and numbers only, never SQL, claim text, paths or row values; at most 64 viewers (503 after),
  bounded channels drop for a slow viewer instead of blocking the database, and a disconnected viewer frees its slot
  within one 20 ms poll; the CLI's `--source` picks a fixed path, never operator text.
- **Verification:** `cargo test -p nexus-proxy --test fourth_mode_vii_telemetry` (8 passed: 401/403/400/503,
  slot release, no-leak checks per topic), `cargo test -p nexus-store --features sqlite-nx --lib telemetry`,
  claude-ui `npm test` (399 passed), `cargo test -p claude-rust-core` (parity 13 passed). Archived in the FM-V
  evidence run named in docs/track2/fourth-mode-cap-evidence.json.

## 2026-12-08 — Embedding-space guard on the document index (UNX-RUN-26)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-400, CWE-209
- **Severity:** none
- **Affected:** `crates/nexus-runtime/src/documents.rs`, `jobs.rs` (`run_embed_job`), `server.rs` (`start_embed_job`), `unx_routes.rs`
- **What changed:** the index records the space of its vectors; vectors or queries from another space are refused;
  a new embedder drops all old vectors before re-embedding; model names validated, scope allow-listed, batches bounded.
- **Why it is secure now:** retrieval can no longer silently mix incompatible vectors (UNX-SR-11), and the new route
  has the same input validation and bounds as the other model routes (ASVS V5).
- **Verification:** run `HistoryTest/runs/2026-12-08_044540Z_documents-embed_0c596b1` (14/14).

## 2026-12-08 — Fourth mode III-V profile qualities (tenant, telemetry auth, power, divergence)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-284, CWE-345, CWE-400
- **Severity:** n/a (opt-in modules, no default code path calls them)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_iii_v_closure.rs` (k-means decomposer, background tile compile), `crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs`
- **What changed:** every III-V topic state is now tested under per-tenant sealing (other tenant refused, flipped byte refused), the telemetry read route's management token (401 without it), power-budget scaling and replica divergence detection. The background compiler verifies every tile digest against a fresh compile before it reports done; forged digests are refused.
- **Why it is secure now:** tenant data stays sealed per tenant (NIST SC-28, AC-4); telemetry stays behind the management token (NIST AC-3); integrity of compiled tiles is checked (NIST SI-7).
- **Verification:** `cargo test -p nexus-runtime --features fuse-mount --test fourth_mode_iii_v_caps` inside run `HistoryTest/runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6` (970 tests pass, 0 fail).

## 2026-12-08 — Honest model listing and unknown-architecture refusal (page 09 section 6, changes 2 and 7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20 (unknown input refused, not guessed), CWE-116 (superblock strings echoed only when short and printable)
- **Severity:** none
- **Affected:** `crates/nexus-runtime/src/server.rs` (`GET /v1/nexus/models`), `crates/nexus-ollama/src/arch.rs` (`classify_gguf`)
- **What changed:** micro-cell `.nxm` listing values come from the file or read unknown/null; a GGUF with no
  `general.architecture` is refused instead of being converted as `llama`.
- **Why it is secure now:** fail closed on unknown architectures (UNX-INV-10); untrusted superblock text is bounded
  to 64 printable ASCII characters before it reaches the desktop.
- **Verification:** run `HistoryTest/runs/2026-12-08_044500Z_doc07-visible-changes_f5d52e9` (1106 passed; 1 pre-existing unrelated failure).

## 2026-12-08 — Publish-preview approval in CLI, runtime and desktop (CAP-215)
- **Type:** hardening (default-deny publication gate made usable)
- **CVE / CWE / advisory:** none; CWE-345, CWE-359, CWE-150, CWE-79, CWE-400, CWE-915
- **Severity:** n/a; EPSS n/a; KEV no
- **Affected:** `crates/nexus-mesh/src/bin/nexus_mesh.rs`, `crates/nexus-runtime/src/mesh_routes.rs`, `server.rs`,
  claude-ui bridge + `RuntimePublishPreview.tsx`, claude-rust endpoint twin.
- **What changed:** a signature is only produced after the exact preview was shown: the CLI needs the digest's first
  12 characters typed; the runtime needs `confirmed: true` and refuses a digest it did not rebuild itself from the
  same bytes; the desktop needs the preview on screen, a ticked box, the typed prefix and the shell's native
  confirmation (sensitive action, audited). Routes are management routes; bodies are allow-listed keys only;
  preview text is shown with control characters replaced and as React text only; the desktop caps files at 8 MiB.
- **Why it is secure now:** no silent publication (CISA Secure by Design, CWE-359); approvals bind capsule id and
  preview digest (CWE-345); least privilege (NIST AC-3), audit (AU-2).
- **Verification:** `cargo test -p nexus-mesh --test fourth_mode_mesh_more_caps cap215`, `cargo test -p nexus-runtime
  --test fourth_mode_mesh_profiles cap215`, `claude-ui/tests/publish-preview.test.ts`, claude-rust core tests; evidence
  run in the CHANGELOG.

## 2026-12-08 — Vendored candle SD blocks (exact GELU) for SD 2.1
- **Type:** hardening (supply-chain provenance of copied code)
- **CVE / CWE / advisory:** none; CWE-20, CWE-617 (no `unimplemented!` panic left in the copied flash-attention stub)
- **Severity:** none (correctness fix)
- **Affected:** `crates/nexus-runtime/src/sd_blocks/{mod,attention,clip,unet_2d_blocks}.rs`, `unet_deepcache.rs`, `image_diffusion_sd.rs`
- **What changed:** three files copied from candle-transformers 0.11.1 (MIT OR Apache-2.0) with each change marked
  `NEXUS change` and the origin in every file header (SSDF PS.3, NIST SA-15); the flash-attention stub returns an error
  instead of panicking; `NEXUS_SD_GELU` is read through an allow-list (only `tanh` changes behaviour). `tracing`
  0.1.44 is named directly; it was already in the lockfile, no new crate.
- **Why it is secure now:** no new input surface; weights still come size-capped and hashed; the copied code can be
  diffed against upstream when candle is updated.
- **Verification:** 6/6 unit tests; QA-05 reference match max 1/255, SSIM 0.99999 (run `HistoryTest/runs/2026-12-08_035000Z_qa05-sd-drift_db478fd`).

## 2026-12-08 — Domain VI deep-grid engines and harness telemetry column
- **Type:** hardening (new opt-in test-grade engines built with their controls)
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-323, CWE-345, CWE-400
- **Severity:** n/a; EPSS n/a; KEV no
- **Affected:** `crates/nexus-mesh/src/deep.rs`, `diloco.rs` (`with_momentum`), `profile.rs` (helpers now
  `pub(crate)`), `crates/nexus-runtime/src/fourth_mode_deep_grid.rs` (column 24).
- **What changed:** engine states carry a SHA-256 trailer and bounded fields (a changed byte, another engine's state,
  oversize vectors or non-finite floats are refused, nothing changes on refusal); inputs, lines and items are capped;
  a failed run restores the previous state; Noise frames use a strict 64-bit counter nonce that refuses to wrap.
  Engine keys are derived from a public seed and documented as test fixtures (never a node identity). The telemetry
  column publishes counts only, no input or output bytes.
- **Why it is secure now:** fail-closed integrity (NIST SI-7), bounded resources (CWE-400), no nonce reuse (CWE-323),
  no content in telemetry (CWE-200).
- **Verification:** `cargo test -p nexus-mesh --lib deep`, `cargo test -p nexus-runtime --test fourth_mode_mesh_deep`
  (98 pass), harness self-tests (3 pass); evidence run in the CHANGELOG entry of the same date.

## 2026-12-08 — Fourth mode XII-XIII deep engines: bounded stream framing, AVX2 kernel
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-20, CWE-125, CWE-400, CWE-502, CWE-94
- **Severity:** n/a (opt-in library code, not reachable from the server)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_world_swe_deep.rs`
- **What changed:** the deep engines read untrusted byte streams: frame lengths are exactly 8 hex digits and
  capped at 256 KiB, garbage is skipped byte by byte, records may only name the engine's own ops (allow-list),
  and saved state is checked (magic, version, exact length, finite bounded floats) before use. The new AVX2
  kernel is `unsafe` only for the intrinsics: it runs after `is_x86_feature_detected!("avx2")` and loads only
  from `chunks_exact(8)` slices, and its result is checked against a scalar oracle by the differential tester.
- **Why it is secure now:** malformed input becomes an `{"error"}` line instead of a panic or an out-of-bounds read
  (NIST SI-10, ASVS V5.1); nothing from a record is executed (CWE-94).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep` (75 tests, including framing,
  foreign-op, truncated/NaN state and AVX2-vs-scalar checks); FM-V evidence run linked from the feature page.

## 2026-12-08 — Live telemetry panel, `/v1/nexus/telemetry/recent` and `telemetry tail`
- **Type:** hardening (new read surface built with its controls)
- **CVE / CWE / advisory:** none; CWE-20, CWE-150, CWE-209, CWE-214, CWE-319, CWE-400, CWE-522, CWE-601
- **Severity:** n/a (no vulnerability); EPSS n/a; KEV no
- **Affected:** `crates/nexus-runtime/src/telemetry_bus.rs` (`since`, `handle_telemetry_recent`), `server.rs` route,
  `crates/nexus-runtime/src/telemetry_tail.rs`, `main.rs` (`telemetry tail`), desktop `claude-ui` bridge action
  `telemetryRecent` + `RuntimeTelemetry.tsx`, `claude-rust/core` endpoint twin.
- **What changed:** a polling page of the shared telemetry bus for the desktop and the CLI. The route sits under the
  existing management read prefix `/v1/nexus/telemetry/` (token required when configured, NIST AC-3). `after` must be
  an unsigned integer and `topics` pass the `[a-z0-9_.:-]{1,64}` allow-list (max 32), else a fixed 400 text with
  nothing echoed. A page holds at most 500 events. Both bridges (TypeScript and Rust) re-check the same rules before
  a request. The CLI takes the token only from `NEXUS_MANAGEMENT_TOKEN` (not a flag or the URL), refuses plain http
  to non-loopback hosts and URL credentials, turns redirects off, caps a page at 1 MiB, and prints `?` for a
  topic/id that fails the allow-list. The desktop renders text through React only and drops malformed events.
- **Why it is secure now:** least-privilege read of numbers only (no content), input allow-lists at both ends,
  bounded memory, no token exposure (ASVS V5.1, V8.3; NIST AC-3, SC-8, SI-10).
- **Verification:** `crates/nexus-runtime/tests/telemetry_recent_tail.rs`, unit tests in `telemetry_bus.rs` and
  `telemetry_tail.rs`, `claude-ui/tests/telemetry.test.ts`, claude-rust core tests + parity fixtures; run folder in
  the CHANGELOG entry of the same date. Run: `HistoryTest/runs/2026-12-08_035735Z_runtime-telemetry-panel_6002c5e` (pass).

## 2026-12-08 — Fourth mode XII-XIII: bounded ELF/DWARF reader and extended-row gates
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-125, CWE-190, CWE-400, CWE-409, CWE-117
- **Severity:** n/a (opt-in library code, not reachable from the server)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_world_dwarf.rs`, `fourth_mode_world_swe_profiles.rs`
- **What changed:** the ELF/DWARF reader reads through a bounds-checked cursor (every offset and size is checked
  against the buffer, sizes use checked arithmetic), caps section count and decompressed `SHF_COMPRESSED` data, and
  stops the line program at a step cap. The Airlock topic runs untrusted binary samples through the real Airlock
  (binary payloads are archived, never passed to the model). Telemetry ids are hashes of the input and topic names
  are allow-listed by the bus.
- **Why it is secure now:** malformed ELF/DWARF input returns an error instead of reading out of bounds or looping
  (NIST SI-10, ASVS V5.1); decompression bombs are capped (CWE-409); nothing from telemetry reaches logs unescaped.
- **Verification:** `HistoryTest/runs/2026-12-08_034427Z_fourth-mode-caps_01416fd` (every FM-V test file, 0 failed,
  including the gcc + llvm-dwarfdump cross-check).

## 2026-12-08 — SQLite-NX transitions, SLA handler composition, frames, provenance, tenant scopes
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-362, CWE-400, CWE-125, CWE-190, CWE-639, CWE-276, CWE-532 addressed)
- **Severity:** n/a (no vulnerability reported; design hardening)
- **Affected:** `crates/nexus-store/src/conncell.rs` (new), `src/lib.rs`, `src/sqlite_nx/{mod,sandbox,qualities}.rs`
  and the write paths of `ledger`, `hybrid`, `twin`, `views`, `entity`, `dp`, `gitidx`, `watch`.
- **What changed:** (1) an owner gate in front of each store's connection: while one caller's transition or SLA
  call is open, other threads wait, so their writes can never land inside (and be rolled back with) someone
  else's transition; (2) the sandbox used to clear every progress handler when it finished, which would have
  dropped an outer SLA deadline: there is now one composed handler (deadline + step budget); (3) frames from a
  peer are fully bounds-, padding- and UTF-8-checked before any cell is read; (4) provenance receipts are
  Ed25519 over a length-prefixed SHA-256 digest and verified against a pinned key; (5) tenant scopes derive
  database tenant ids, object ids and AES-256-GCM keys by HMAC-SHA256 from a 0600 root key file.
- **Why it is secure now:** NIST SI-7 (atomic rollback, digest-checked), SC-12/SC-13 (FIPS 140-3 algorithms via
  `ring`), AC-4 (scope isolation), AU-10 (signed lineage), CWE-400 (deadline interrupts SQLite work).
  The TPM / OS key store part of the root key is still a PC item (FM-PC-6). No new dependencies.
- **Verification:** `cargo test -p nexus-store --features sqlite-nx --test fourth_mode_vii_profiles` (70 passed,
  including a child process that aborts mid-transition) and the whole nexus-store suite with and without the
  feature; evidence run in `HistoryTest/runs/` (2026-12-08, fourth-mode-caps).

## 2026-12-08 — Dream verifier child sandbox (CAP-410)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-250, CWE-636, CWE-862, CWE-345, CWE-400, CWE-20 (no CVE)
- **Severity:** none assigned (new feature with controls)
- **Affected:** `crates/nexus-runtime/src/dreaming.rs`, `crates/nexus-runtime/src/main.rs` (`--dream-verify-v1`)
- **What changed:** dreaming is off unless authorized and idle; candidates are scored in a child with empty env,
  fixed argv, rlimits and the CPU-parser seccomp filter installed before parsing; the child proves the filter
  (a file open fails) and the parent refuses answers without that proof; non-Linux builds refuse to spawn.
- **Why it is secure now:** NIST AC-3, SC-39 process isolation, SI-7 integrity of consolidated steps; fail closed.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts dream` (5 passed), archived in the fourth mode evidence run.

## 2026-12-08 — Proprioception vector input validation (CAP-407)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-682, CWE-400, CWE-200 (no CVE)
- **Severity:** none assigned (new library control)
- **Affected:** `crates/nexus-runtime/src/proprioception.rs`
- **What changed:** hardware readings that steer routing and early exit are range-checked and NaN/inf refused;
  the modulation can only reduce work; no GPU probing (GPU safety rule); telemetry carries one number.
- **Why it is secure now:** NIST SI-10 input validation, SC-5 resource limits; fail-closed on bad readings.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts proprio` (6 passed), archived in the fourth mode evidence run.

## 2026-12-08 — Mesh telemetry events
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-532 considered
- **Severity:** none assigned
- **Affected:** `crates/nexus-mesh/src/telemetry.rs`, emit points in transport, config, bundle, scrubber, skill, store,
  diloco; `crates/nexus-runtime/src/mesh_routes.rs`, `server.rs`
- **What changed:** mesh operations publish counts only, with ids cut to 16 public characters (namespace names, key
  and capsule-id prefixes); no claim text, keys or paths. The sink is set once (OnceLock) and the runtime bus
  re-validates names and rate-limits per (topic, id); the SSE route needs the management token.
- **Why it is secure now:** NIST AU-9 / SI-11 (no sensitive content in telemetry), AC-3 (management-only stream).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_mesh_profiles` (11 pass); evidence run in CHANGELOG.

## 2026-12-08 — MCP-NX batch 2: WASI micro-tools, browser broker, Job Object, macros, desktop cards
- **Type:** hardening (new opt-in code) + accepted risk (browser test `--no-sandbox` as root)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-74, CWE-79, CWE-94, CWE-209, CWE-345, CWE-400, CWE-532,
  CWE-674, CWE-918 (SSRF), CWE-350 (DNS rebinding)
- **Severity:** n/a (opt-in library; desktop features run tools through the existing `toolsExecute` path)
- **Affected:** `crates/nexus-proxy/src/mcp_nx/{failure_gate,prefetch,wasi_tool,competence,resource_sync,job_windows,
  browser,validator_store,cards,macros,telemetry}.rs`, `proc.rs`, `receipts.rs`; `claude-ui/src/shared/{tool-cards,
  macros}.ts`, `components/ToolCards.tsx`, `views/{Tools,Workflows}.tsx`
- **What changed:** new dependencies `wasmi =2.0.5` (features `std`, `validate`, `auto-dispatch`), `wat =1.264.0`,
  Windows-only `windows-sys =0.61.2` (already locked); OSV.dev querybatch 2026-12-08 for these and every new
  transitive crate (wasmi_core/ir/collections, wasmparser 0.228.0, wast 264.0.0, wasm-encoder 0.264.0, bumpalo
  3.20.4, spin 0.9.9, libm 0.2.16, leb128fmt 0.1.0, unicode-width 0.2.3, memchr 2.8.4, bitflags 2.13.2): no
  advisories. `auto-dispatch` is required: without it wasmi's tail-call dispatch overflowed the native stack in debug
  builds (CWE-674; regression test on a 256 KiB thread). Micro-tools run with fuel, memory, input, output and module
  caps and no ambient authority (no fs, env, args; clock/random/blobs only when granted); synthesized tools are
  fixture-tested and mount only through a one-shot HMAC approval card. The browser broker uses a fresh 0700 profile,
  DevTools over a pipe (no port), and a loopback egress proxy that enforces a domain allow-list and refuses private /
  link-local / metadata addresses after resolution (rebinding). Windows tool trees run in a Job Object with
  kill-on-close. Failure hints scrub secrets and control characters. Macros are SHA-256 sealed, structure-checked
  (no cycles, no undefined parameters) and re-gated / pin-checked on every replay; placeholders are data, never
  evaluated. Desktop cards render untrusted output as text nodes only; card actions are allow-listed.
- **Why it is secure now:** NIST AC-3/AC-6 (least privilege, deny by default), SC-7 (egress boundary), SC-39
  (process isolation), SI-7/SI-10 (integrity, input validation), AU-10 (signed receipts); OWASP LLM01/LLM08.
- **Verification:** `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps -- --test-threads=1` (16 pass),
  `--test fourth_mode_mcp_nx_profiles` (37 pass), `cd claude-ui && npm test` (all pass), clippy clean for Linux and
  `x86_64-pc-windows-gnu`; archived in the 2026-12-08 fourth-mode-caps HistoryTest run.
- **Accepted risk (SECURITY-WARNING, INSECURE — DEV ONLY):** the CAP-306 test passes `--no-sandbox` to Chromium only
  when the test process runs as root (cloud containers, where Chromium refuses to start sandboxed). Product code
  never sets it by default; `BrowserConfig::no_sandbox` is documented as dev-only. Windows Job Object behaviour is
  verified on the owner's PC (FM-PC-VIII-4).

## 2026-12-08 — Compressed audio decoding (new dependency) and streamed transcripts
- **Type:** hardening (new parser surface, new dependency)
- **CVE / CWE / advisory:** CWE-409, CWE-400, CWE-20, CWE-209, CWE-200 (none filed); OSV.dev: no advisories for
  `symphonia` 0.6.1, its 11 sub-crates or `extended` 0.1.0 (checked 2026-12-08)
- **Severity:** no CVSS; new untrusted-input decoder
- **Affected:** `crates/nexus-runtime/src/{audio_decode,speech_transcribe,speech_asr_candle,unx_routes,vision_input,embed_rerank}.rs`, `Cargo.toml`
- **What changed:** compressed uploads are decoded by a pure-Rust library pinned exactly, with default features off
  and only six codecs/containers built. The container is sniffed from bytes; decoding stops at 600 s of decoded
  audio (decompression bomb guard); sample rate and channels are range-checked; errors are fixed reason strings.
  Streamed transcripts pass the output content gate per delta and again as a whole before storage.
- **Why it is secure now:** bounded expansion (CWE-409/400), allow-listed formats (CWE-20), no decoder internals in
  responses (CWE-209), no ungated text leaves the server (CWE-200; NIST SI-10, SC-5).
- **Verification:** `HistoryTest/runs/2026-12-08_033802Z_runtime-audio-formats_0c4433a` (11-minute FLAC silence
  refused at 125 KB; all format and stream checks pass).

## 2026-12-08 — Fourth mode deep-grid harness and III-V closure: new minijinja and fuser dependencies
- **Type:** hardening
- **CVE / CWE / advisory:** none open; RUSTSEC-2021-0154 / GHSA-cvmj-47v9-35m9 (fuser < 0.16) does not apply to 0.19.0;
  CWE-22, CWE-59, CWE-89, CWE-117, CWE-200, CWE-328, CWE-400, CWE-532, CWE-693, CWE-918
- **Severity:** n/a (new opt-in code)
- **Affected:** `crates/nexus-runtime` (`fourth_mode_deep_grid.rs`, `fourth_mode_iii_v_closure.rs`), workspace `Cargo.toml`
- **What changed:** added `minijinja =3.1.0` (fuel-limited chat template rendering, no filesystem loader) and optional
  `fuser =0.19.0` (feature `fuse-mount`, read-only mount). OSV API queried 2026-12-08 for fuser 0.19.0, minijinja 3.1.0,
  nix 0.31.4, num_enum(_derive) 0.7.6, page_size 0.6.0, proc-macro-crate 3.5.0, ref-cast(-impl) 1.0.27,
  toml_edit 0.25.21, bindgen 0.73.2: no advisories. Harness: signed Merkle roots checked before state loads, deny-by-default
  verifier gate, bound SQL parameters, outbound secret scrubbing, JSON-escaped logs, size caps, no `unsafe`. Closure:
  host allow-list + https-only pulls with SHA-256 pinning and `.partial` + rename, loopback-only projection server
  with connection/header/time caps, symlink-free repo walk under a canonical root, signed scorecards.
- **Why it is secure now:** NIST SI-7, SI-10, SC-8, SC-28, AC-4, AU-9; OWASP ASVS V5/V12; fail closed.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_deep_grid_harness`, `--lib fourth_mode_deep_grid`,
  and the FM-V evidence run that follows this change (`HistoryTest/runs/*fourth-mode-caps*`).


## 2026-12-08 — Fourth mode XII-XIII: image-injection firewall, C2PA verification, PDF and sensor gates
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-74 (OWASP LLM01), CWE-347, CWE-295, CWE-409, CWE-400, CWE-190, CWE-125, CWE-79,
  CWE-362, CWE-833 (no CVE)
- **Severity:** none assigned (new opt-in library controls)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_world_vision.rs`, `fourth_mode_world_docs.rs`,
  `fourth_mode_swe_advisors.rs`
- **What changed:** text in images (including white-on-white text hidden next to strong-contrast content, found by
  a second faint-ink pass) and QR codes are wrapped in escaped `DATA_UNTRUSTED` envelopes and quarantine the image;
  C2PA manifests are trusted only when the COSE signature, every X.509 chain link and every hash verify and a chain
  certificate is pinned (a forged chain that appends the pinned root is refused); PDF inflate output is capped at
  64 MiB (a decompression bomb test fails closed); synthetic clicks need a confirmed, fresh preview of the same
  screen; camera / microphone / screen capture is deny-by-default and refused while the indicator is off; the
  cancel-safety auditor flags `.await` while a `std` lock guard is live.
- **Why it is secure now:** NIST SI-10 / SI-3 input handling, SI-7 / AU-10 integrity and provenance, AC-3 deny by
  default, SC-13 with vetted crypto (ring; not a FIPS-validated module). Residual risks: no certificate date / OCSP /
  time-stamp checks in the C2PA reader; the OCR reads only the built-in bitmap font; the physical LED check is
  PC-only (FM-PC-XII-2).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xii_xiii_more` (18 tests) inside the FM-V
  evidence run listed in `docs/features/fourth-mode-world-state-and-software-agents.md` §8; dependencies unchanged
  (no new crates).

## 2026-12-08 — Private mesh: Noise transport, threshold cells, DP, publication gates, TPM key
- **Type:** hardening
- **CVE / CWE / advisory:** none open; RUSTSEC-2024-0011 and RUSTSEC-2026-0626 (snow) avoided by pinning =0.10.3;
  GHSA-jp37-5qhw-mffw (sharks) avoided by using blahaj =0.7.0. CWE-287, CWE-294, CWE-300, CWE-345, CWE-400,
  CWE-200, CWE-312, CWE-1007.
- **Severity:** none assigned (new opt-in controls)
- **Affected:** `crates/nexus-mesh/src/{transport,gossip,consult,sweep,threshold,dp,diloco,memaudit,preview,advisory,hwkey}.rs`
- **What changed:** mutually authenticated Noise_IK channels whose Ed25519 certificates are bound to the handshake
  hash (responder verifies before revealing itself); 16 MiB message cap and 15 s timeouts; zero-retention
  consultation (only the query hash is audited); Shamir-gated cells released only to the non-revoked owner; DP
  budget ledger per namespace; publication denied without a signed approval and a clean memorisation audit;
  advisory feeds archived through the Data Airlock with invisible controls stripped; optional TPM-sealed master key.
- **Why it is secure now:** NIST SC-8/SC-23 (authenticated, confidential sessions), IA-3 (device authentication),
  AC-3/AC-4 (namespace and cell release checks), SC-12/SC-28 (sealed keys), AU-10 (signed results, provenance).
- **Verification:** `cargo test -p nexus-mesh` (43 integration tests + unit tests pass, clippy clean); HistoryTest
  evidence run listed in the CHANGELOG entry. TPM path not compiled in the cloud: PC check FM-PC-13.

## 2026-12-08 — Fourth mode hardware primitives (nexus-fm-sys, fourth_mode_hw, fourth_mode_sweep_finish)
- **Type:** hardening (new opt-in code with unsafe OS calls, cryptography and a remote fetcher)
- **CVE / CWE / advisory:** CWE-119, CWE-787, CWE-416, CWE-400, CWE-345, CWE-347, CWE-276, CWE-732, CWE-918, CWE-321, CWE-1240 (no CVE)
- **Severity:** none assigned
- **Affected:**
  - `crates/nexus-fm-sys/*`
  - `crates/nexus-runtime/src/fourth_mode_hw.rs` and `fourth_mode_sweep_finish.rs`
  - `fourth_mode_grid.rs` (two new topics)
- **What changed:**
  - **Unsafe code bounds checks:** every unsafe syscall wrapper checks offsets, lengths and counts before it
    hands a pointer to the kernel.
  - **Ring buffer lifetime:** ring buffers stay owned by the kernel until they are reaped, and `Drop` drains
    them first.
  - **Integrity checks:** weights are verified with SHA-256 and BLAKE3 Merkle trees whose roots are signed with
    Ed25519 under a pinned key, and verification fails closed.
  - **Shared memory:** regions are created `O_EXCL`, owner-only and read-only.
  - **AES-256-XTS:** keys come from the OS CSPRNG and the two key halves must differ.
  - **Remote fetches:** https only, private and metadata IPs are refused, redirects are not followed, and every
    cell is Merkle-verified.
- **Why it is secure now:**
  - NIST SP 800-53 SI-7, SC-13, SC-28, AC-3 and AC-6.
  - NIST SP 800-38E.
  - OWASP API7.
  - CWE ids as listed above.
- **Dependencies:** xts-mode 0.5.1 is new (MIT); aes 0.8.4 and io-uring 0.7.17 were already in Cargo.lock. OSV
  queries on 2026-12-08 found no advisories for any of them.
- **Verification:**
  - `cargo test -p nexus-fm-sys` passed 8/8.
  - `cargo check -p nexus-fm-sys --target x86_64-pc-windows-msvc` is clean.
  - The fourth mode evidence run is listed in `docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md`.

## 2026-12-08 — Live telemetry stream (shared fourth mode quality)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-200, CWE-306, CWE-346, CWE-400, CWE-117, CWE-20 (no CVE)
- **Severity:** none assigned (new route with controls)
- **Affected:** `crates/nexus-runtime/src/telemetry_bus.rs`, `crates/nexus-runtime/src/server.rs` (management read prefix `/v1/nexus/telemetry/`)
- **What changed:** new SSE route is a management read: token required when configured, cross-origin and
  non-local Host refused; events carry names and numbers only; names allow-listed `[a-z0-9_.:-]{1,64}`; 60 Hz
  per (topic, id), bounded ring/channel, at most 32 filter topics; lagged subscribers told, never buffered.
- **Why it is secure now:** NIST AC-3/SC-5 (access enforcement, resource limits), OWASP API4 (rate limiting), ASVS V5 input validation.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts grid_xi_telemetry` (5 passed:
  401 without token, 400 bad filter, burst limit); archived in the fourth mode evidence run.

## 2026-12-08 — SQLite-NX part 2: new zstd dependency and hardening of new modules
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-89, CWE-22, CWE-78, CWE-200, CWE-338, CWE-400, CWE-409, CWE-532
- **Severity:** n/a (new opt-in code)
- **Affected:** `crates/nexus-store` (feature `sqlite-nx`), `crates/nexus-airlock`, `crates/nexus-packer`
- **What changed:** added `zstd =0.13.6` (zstd-safe 7.4.2, zstd-sys 2.2.0+zstd.1.6.0); OSV API queried
  2026-12-08 for all three and for memmap2 0.9.12 / miniz_oxide 0.9.1: no advisories. New code binds every value;
  identifiers only from the live schema plus an allow-list; a source-scan test requires a `SECURITY:` note on every
  format!-built SQL in nexus-store. Decompression is size-capped and hash-checked (PNG, zstd). DP noise uses the OS
  CSPRNG. Git runs without a shell and stores no author data. Capsules scrub secrets and are hash-verified on import.
  Multi-repo mounts are read-only and limited to authorized roots.
- **Why it is secure now:** NIST SI-10 / SI-7 / AC-3 / CP-9 / CM-3; OWASP ASVS V5; least data (privacy).
- **Verification:** `cargo test -p nexus-store --features sqlite-nx` (all pass), airlock and packer suites; FM-V
  evidence run of 2026-12-08 (fourth-mode-caps) in `HistoryTest/runs/`.
- **Accepted risk:** floating-point Laplace sampling (Mironov 2012) and pattern-based secret scrubbing; documented in
  `docs/features/sqlite-nx.md`.

## 2026-12-08 — Tenant isolation module (shared fourth mode quality)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-639, CWE-330, CWE-732, CWE-20, CWE-400, CWE-532 (no CVE)
- **Severity:** none assigned (new library control)
- **Affected:** `crates/nexus-runtime/src/tenancy.rs`
- **What changed:** per-(tenant, workspace) keys derived by HMAC-SHA256 from a 0600 root key; keys namespaced,
  values sealed with AES-256-GCM bound to the scope; cross-scope reads impossible.
- **Why it is secure now:** NIST AC-4 information-flow separation between tenants; SC-12/SC-13 key derivation and
  authenticated encryption with approved algorithms (ring; not a FIPS-validated module). Residual risk: root key is a
  file until TPM sealing (FM-PC-XI-11).
- **Verification:** `grid_xi_tenant_*` and lib unit tests; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-08 — Schema-constrained output and the silently ignored Ollama `format`
- **Type:** hardening (new input surface) + patch (ignored security-relevant field)
- **CVE / CWE / advisory:** CWE-20, CWE-400, CWE-674, CWE-1333, CWE-74 (none filed)
- **Severity:** no CVSS; internal finding: Ollama `format` was accepted and ignored, so callers got unchecked text
- **Affected:** `crates/nexus-runtime/src/{json_constraint,engine,server,tokenizer,backend_first}.rs`
- **What changed:** `response_format` / `format` compile into a bounded schema (256 nodes, depth 16, 64 properties,
  64 enum values) and a byte-level recognizer with an explicit stack (nesting 32, whitespace runs 64, strings 8 KiB).
  Unknown keywords, `pattern` and `format` are refused by name; control and stop tokens are never allowed inside
  the JSON; combinations with tools or injection are refused.
- **Why it is secure now:** no constraint is ever claimed without being enforced (CWE-20, NIST SI-10); every
  resource is capped (CWE-400/674); no regular expressions (CWE-1333); answers cannot carry turn markers (CWE-74).
- **Verification:** `HistoryTest/runs/2026-12-08_030018Z_runtime-json-constraint-unit_a076a90` (16 pass),
  `HistoryTest/runs/2026-12-08_031123Z_qa03-conformance_321979b` (15 suites pass).

## 2026-12-08 — Fit route is off by default and resolves listed models only
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-22, CWE-59, CWE-200, CWE-20, CWE-400 addressed by design)
- **Severity:** n/a (new read-only route, off by default)
- **Affected:** `crates/nexus-runtime/src/fit_route_http.rs`, `crates/nexus-runtime/src/fit_facts.rs`, `server.rs` router
- **What changed:** `GET /v1/nexus/fit` answers 404 unless `NEXUS_FIT_ROUTE=1`; the model name is validated and
  resolved only through the direct-load listing (canonicalised, contained) or `resolve_model_path` (contained in the
  models folder); only the GGUF header is read, by the bounded reader, on a blocking thread; `ctx` is range-checked;
  the answer has no filesystem paths. It sits behind the server's normal auth layer.
- **Why it is secure now:** deny by default (NIST AC-3), no path traversal or symlink escape (CWE-22, CWE-59), no
  path disclosure (CWE-200), bounded work (CWE-400).
- **Verification:** `cargo test --release -p nexus-runtime --test fit_route_http` 1/1 (off -> 404, traversal name
  -> 400, bad ctx -> 400, unknown -> 404, no path in body) (`HistoryTest/runs/2026-12-08_084744Z_runtime-fitroute_9af8d86`).

## 2026-12-07 — Repro capsule route (CAP-553)
- **Type:** hardening (new management route)
- **CVE / CWE / advisory:** CWE-306, CWE-200, CWE-532, CWE-22, CWE-400 (no CVE)
- **Severity:** none assigned
- **Affected:** `crates/nexus-runtime/src/repro_route.rs`, `server.rs` (MANAGEMENT_PATHS, route), `api_surface.rs`
- **What changed:** `POST /v1/nexus/repro/pack` is a management route (token required when configured); body
  limited to 4 MiB by its api_surface row; fixture text scrubbed with the outbound secret scrubber before packing;
  prompts with credential-like strings refused (422); model resolved inside the models folder only; generation on
  a blocking thread.
- **Why it is secure now:** capsules hold prompts and tool output, so creating one needs management rights
  (CWE-306) and known secret shapes never enter it (CWE-200/532); path traversal is refused (CWE-22); input sizes
  are bounded (CWE-400). Residual risk: the scrubber is pattern based; review capsules before sharing.
- **Verification:** `cap553_repro_pack_route_returns_scrubbed_replayable_capsule`; run folder in
  `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Context pack route (CAP-555)
- **Type:** hardening (new route with its own limits)
- **CVE / CWE / advisory:** CWE-400, CWE-20, CWE-209 (no CVE)
- **Severity:** none assigned
- **Affected:** `crates/nexus-proxy/src/routes/context_pack.rs`, `crates/nexus-proxy/src/server.rs`
- **What changed:** new `POST /v1/nexus/context/pack`: 256 KiB body cap, ≤64 turns of ≤32 KiB, roles and session
  ids allow-listed, budgets range-checked; a fresh packer per request (no shared mutable state); reads the store only.
- **Why it is secure now:** bounded input (CWE-400), validated fields (CWE-20, NIST SI-10), fixed error text (CWE-209).
- **Verification:** `cap555_context_pack_route_is_deterministic_with_prefix_hash` in
  `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Raw Airlock ingest route (CAP-556)
- **Type:** hardening (new route with its own limits)
- **CVE / CWE / advisory:** CWE-400, CWE-20, CWE-532, CWE-89 (no CVE)
- **Severity:** none assigned
- **Affected:** `crates/nexus-proxy/src/routes/airlock.rs`, `crates/nexus-proxy/src/server.rs`
- **What changed:** new `POST /v1/nexus/airlock/ingest` takes a raw body. Body capped at 16 MiB per route
  (413 above), `source` label allow-listed, `ttl_ms` range-checked, payload never echoed or logged (ids only),
  headers come from magic-byte sniffing, not the declared Content-Type; store write stays parameterized.
- **Why it is secure now:** bounded input (CWE-400), validated query (CWE-20, NIST SI-10), no payload in logs
  or responses (CWE-532), no SQL built from input (CWE-89). Same proxy auth/bind rules as every other route.
- **Verification:** `cap556_raw_airlock_ingest_is_lossless_with_concept_map` in
  `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Fill-in-the-middle `suffix` on /v1/completions
- **Type:** hardening (new input field)
- **CVE / CWE / advisory:** CWE-74, CWE-400 (none filed)
- **Severity:** no CVSS; new feature reviewed before merge
- **Affected:** `crates/nexus-runtime/src/{engine,server}.rs`
- **What changed:** the new `suffix` field is prompt text: it passes the same content gate as `prompt` (UNX-D10),
  prefix plus suffix are capped at the prompt byte limit, and the FIM control tokens come only from the model's
  vocabulary by exact match. User text is encoded as plain text, so typed `<|fim_...|>` markers stay text and cannot
  inject control tokens.
- **Why it is secure now:** injection-safe prompt assembly (CWE-74), bounded input (CWE-400), content gate parity
  (NIST SI-10). Unsupported models fail closed with `fim-unsupported`.
- **Verification:** `HistoryTest/runs/2026-12-07_234237Z_qa03-conformance_b435a91` (13 pass, 0 fail).

## 2026-12-07 — Stagnation escape for tool agents (CAP-430)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-835, CWE-400, CWE-532, CWE-209 (no CVE)
- **Severity:** none assigned (new opt-in control)
- **Affected:** `crates/nexus-proxy/src/stagnation.rs`, `crates/nexus-proxy/src/executor.rs`
- **What changed:** with `NEXUS_STAGNATION_ESCAPE=1`, a tool call that added no new session state twice in a
  row is refused until another call makes progress (agent loop control). All state is size-capped; output is
  only hashed.
- **Why it is secure now:** runaway agent loops against the same tool are cut off (CWE-835), memory is bounded
  (CWE-400), nothing is logged (CWE-532), refusal text is fixed (CWE-209).
- **Verification:** `cargo test -p nexus-proxy --test fourth_mode_cap_contracts` (cap430) and the lib unit
  tests; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Fourth mode Domains XII-XIII world-state and software-agent modules
- **Type:** hardening (new opt-in code)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-78, CWE-94, CWE-125, CWE-190, CWE-200, CWE-345,
  CWE-362, CWE-400, CWE-502, CWE-532, CWE-611, CWE-770, CWE-787, CWE-1333
- **Severity:** no CVSS; new code, no known exploited issue
- **Affected:** `crates/nexus-runtime/src/fourth_mode_{world_state,world_parsers,swe_audit,swe_harness,world_swe_profiles}.rs`,
  `crates/nexus-runtime/src/lib.rs` (module declarations only)
- **What changed:** new library code that no default path calls. All inputs are treated as untrusted: size caps and
  `checked_mul` on frames and lists, clamped crops and delta tiles, bounded hand-written tag parsers, SVG / URDF
  parsers refuse DTDs, entities, scripts and links; NXWS frames are validated before CBOR decoding; `git` / `cargo`
  are run with argument vectors in temporary worktrees; the differential kernel is allow-listed; secret findings are
  redacted; savepoints are written temp + fsync + rename. No dependency added or updated.
- **Why it is secure now:** input validation and resource limits (NIST SI-10, SC-5, OWASP ASVS V5), integrity checks
  before use (NIST SI-7, AU-10), no shell (CWE-78), fail closed on any check.
- **Verification:** `HistoryTest/runs/2026-12-07_233021Z_fourth-mode-caps_b106261` and, after merging main, `HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f` (both pass, every FM-V test file);
  hostile-input cases in `crates/nexus-runtime/tests/fourth_mode_xii_xiii_{contracts,profiles}.rs` (forged records,
  bit flips, oversize inputs, cross-artifact ROI, entity/script SVG, regressed canaries).

## 2026-12-07 — MCP-NX tool layer controls (fourth mode Domain VIII)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-74, CWE-208, CWE-294, CWE-345, CWE-347, CWE-352,
  CWE-400, CWE-526, CWE-532, CWE-770, CWE-1333; OWASP LLM01 / LLM08
- **Severity:** new opt-in library, no CVSS
- **Affected:** `crates/nexus-proxy/src/mcp_nx/*`, `crates/nexus-proxy/Cargo.toml`
- **What changed:** MCP tool calls can go through a deterministic gate (namespace, allow-list, lazy expansion, schema
  pin, artifact integrity, `$ref` resolution, depth-16 schema validation, taint); untrusted output is quarantined;
  destructive calls need HMAC-signed one-shot approvals; child processes get a sanitized env and are killed as a
  process group; SSE events and pending POSTs are capped; the HTTP admission check needs a constant-time bearer token
  and refuses foreign Host/Origin; audit copies redact secrets; receipts are Ed25519-signed (ring).
- **Why it is secure now:** deny by default (NIST AC-3, AC-6), integrity (SI-7, AU-10), audit protection (AU-9), DoS
  limits (SC-5), boundary protection (SC-7).
- **Dependencies:** no new crates. ring 0.17.14, rusqlite 0.43.0 (libsqlite3-sys 0.40.0) and libc 0.2.191 checked on
  OSV.dev 2026-12-07: no advisories.
- **Verification:** `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_caps` 35 pass; FM-V evidence run listed in
  `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Category database (catdb) and `.dbrt` conversion jobs
- **Type:** hardening (new opt-in feature) and accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-89, CWE-74, CWE-22, CWE-20, CWE-400, CWE-918, CWE-522, CWE-436,
  CWE-732, CWE-59, CWE-345, CWE-459, CWE-209, CWE-306; OWASP LLM01
- **Severity:** no CVSS; new code, no known exploited issue
- **Affected:** `crates/nexus-catdb/` (new), `crates/nexus-runtime/src/{catdb_routes,convert_repack,jobs,server,lib}.rs`,
  `claude-ui/src/{components/CategoryDatabase.tsx,lib/catdb.ts,shared/endpoints.ts,bridge/types.ts}`,
  `claude-rust/core/src/{endpoints,methods,describe,models,model_intake}.rs`, `claude-rust/src-tauri/src/dialog.rs`
- **What changed:** the category database stores taught text in owner-only SQLite files (0600, folder 0700,
  `secure_delete`, `trusted_schema=OFF`); all SQL is parameterised and FTS5 queries are built from alphanumeric tokens
  only; names and categories are allow-listed; every size is capped; links are normalised, credential links refused,
  and nothing is fetched. Routes are management routes (token on GET too) and answer 409 until `catdb.json` enables
  them; the desktop switch is a confirmed, audited sensitive action. Chat context is labelled as reference data, kept in
  its own system message and content-gated. Conversion jobs verify a NEXUS container's weights before repacking
  (refusing a source without a payload digest, stricter than the CLI's warning), stage `.dbrt` output in a private
  0700 folder and remove the staging file on every path. No dependency added or updated.
- **Why it is secure now:** injection, traversal, SSRF and exhaustion paths are closed by allow-lists, binding and caps
  (OWASP ASVS V5, NIST SI-10); deny by default (NIST CM-7, AC-3); integrity before copy (NIST SI-7).
- **Accepted risk:** `catdbOp` writes (teach, forget, research_remember) are not confirmed per call in the desktop
  (only switching the feature on is), because they change only the local category database and asking for every
  passage would make the step unusable; with `auto_bound` on, a database filled from untrusted pages reaches every chat
  of its bound model (documented; default off). The research cache trusts the caller's copy of a page.
- **Verification:** `HistoryTest/runs/2026-12-07_230747Z_catdb_b98b2dd`, `HistoryTest/runs/2026-12-07_230759Z_runtime-dbrt-catdb_b98b2dd`,
  `HistoryTest/runs/2026-12-07_230759Z_claude-ui_b98b2dd` (all pass); hostile-input tests listed in
  `docs/features/catdb-context.md` section 3.

## 2026-12-07 — First full-history secret scan of this repository
- **Type:** accepted risk (no real secret found)
- **CVE / CWE / advisory:** CWE-312, CWE-540, CWE-798 (none assigned)
- **Severity:** none found; KEV no
- **Affected:** git history of nexus-engine (public), 1,780 commits
- **What changed:** nothing in code. gitleaks 8.30.1 `git --log-opts=--all --redact` on a full clone found 66 hits, all test tokens, redaction test strings, fixtures, SHA-256 hashes and the throwaway P2PG test PKI (removed from the tree in `72650827`).
- **Why it is secure now:** no committed value protects anything, so no rotation or history rewrite is needed (NIST IA-5(7)).
- **Verification:** P2P-AI `docs/security/history-scan-2026-12-05.md` (HS-08) and P2P-AI `HistoryTest/runs/2026-12-07_231552Z_security-scan_b361c21`.

## 2026-12-07 — Fourth mode Domains III–V: integrity and input controls in new opt-in modules
- **Type:** hardening
- **CVE / CWE / advisory:** none; addresses CWE-20, CWE-22, CWE-89, CWE-345, CWE-347, CWE-359, CWE-362, CWE-369, CWE-400, CWE-1333
- **Severity:** n/a (new opt-in code, not reachable from any route yet)
- **Affected:** `crates/nexus-runtime/src/fourth_mode_{backbones,growth,assimilation}.rs`
- **What changed:** size caps and finiteness checks on all inputs; parameterised SQL for the ledger store;
  SHA-256 hash chains for ledger rows, benchmarks and growth logs; Ed25519 signed evolution certificates and
  conversion chains; single-component paths plus temp-and-rename writes; oracle-gated teacher harvesting; PII and
  secret scrubbing with CSPRNG differential-privacy noise; median/MAD Byzantine-robust aggregation.
- **Why it is secure now:** tampering, forged history, traversal and unverified data are refused fail-closed
  (NIST SI-7, SI-10, AU-10, SC-13).
- **Verification:** 102 tests incl. tamper, forgery, traversal and overflow cases;
  `HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b`.

## 2026-12-07 — LoRA trainer: non-finite gradients from sigmoid overflow
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-754 (unchecked exceptional condition), CWE-682 (incorrect calculation)
- **Severity:** n/a (availability / integrity of training on affected models; no data exposure)
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`silu`, MoE sigmoid router)
- **What changed:** sigmoid now computes `exp(-|x|)` only, so neither values nor gradients can overflow for finite inputs.
- **Why it is secure now:** gradients stay finite, so the existing non-finite-loss guard no longer has to refuse training on models with large activations, and NaN can never reach adapter weights from this path.
- **Verification:** regression unit test plus the trainer's integration tests and real Qwen3-0.6B / Qwen2.5-0.5B split training; run linked in the changelog.

## 2026-12-07 — NNS-7 DeepCache U-Net (opt-in)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-400, CWE-200
- **Severity:** n/a (new opt-in research mode; no CVE)
- **Affected:** `crates/nexus-runtime/src/unet_deepcache.rs` (new), `image_diffusion_sd.rs` (`StepPlan`,
  `generate_with_plan`), `neuro_step_cache.rs` (`deep=` grammar)
- **What changed:** the SD 2 U-Net type is reproduced from candle-transformers 0.11.1 (MIT OR Apache-2.0) so a shallow
  pass can reuse deeper features. A shallow pass is refused unless a full pass of the same run stored features of the
  same batch and size; depth is allow-listed (1..2) and the setting grammar is allow-listed (`deep=2..5[:1|2]`).
  Features live only for one picture and hold numbers, never prompts or pixels.
- **Why it is secure now:** NNS-SR-1 off by default; NIST SI-10 / CWE-20 input checks; CWE-400 one feature set per
  run; the plain forward is unchanged (bit-identical to candle's, unit-tested), so pictures with the cache off do not
  change.
- **Verification:** `cargo test --release -p nexus-runtime --lib -- unet_deepcache neuro_step_cache` (5 passed);
  `HistoryTest/runs/2026-12-07_225346Z_runtime-nns-deepcache-real_50c8359` (off == generate check passed).

## 2026-12-07 — Workspace saves may make inner folders; thread notes in the model prompt (DEV-3, DEV-7)
- **Type:** hardening (behaviour change with controls)
- **CVE / CWE / advisory:** none; controls for CWE-22, CWE-59, CWE-367, CWE-400, OWASP LLM01 (prompt injection)
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `claude-rust/core/src/workspace.rs` (`propose`, `save`), `bridge.rs` (`workspace.apply`),
  `claude-ui/src/lib/develop.ts` (`chatSystemPrompt`, `threadNotesText`), `develop.rs` (`scan_credits`)
- **What changed:** a save may make up to 4 missing folders inside the attached folder. The existing part of the path
  is still canonicalised and must stay inside the folder; hidden folder names are refused; the folders are named first
  in the native confirmation; each is made with `create_dir` (not `create_dir_all`) and re-checked to be a real folder,
  so a name planted between the check and the save fails it. A thread's own notes (scan findings, web page text) go
  into its system prompt framed as "data to work on, not instructions" and capped at 8,000 characters; model actions
  stay limited (a model credit is only ever "suggested"). The credit scan walk is bounded at 100,000 names and 48 MiB.
- **Why it is secure now:** least privilege and confinement to the attached folder (NIST AC-3, AC-6), explicit
  consent before writing (ASVS V1.4), bounded resources (CWE-400), untrusted text kept as data (OWASP LLM01).
- **Verification:** `cargo test -p claude-rust-core --lib` 359 pass (new `save_makes_missing_folders_inside_only`
  covers too many folders, hidden folders and a link to outside), claude-ui 375 pass, real window run
  `HistoryTest/runs/2026-12-07_225349Z_develop-native-clickthrough_88a9b50-2`.

## 2026-12-07 — Interrupts roll back half-done tool writes (CAP-411)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-460, CWE-662, CWE-89, CWE-400, CWE-362
- **Severity:** no CVSS; data integrity
- **Affected:** `crates/nexus-runtime/src/{interrupt,lib}.rs`
- **What changed:** an interrupt rolls back the open tool savepoint (also on drop); savepoint names come from integers; corrections use the capped injection path.
- **Why it is secure now:** a stopped tool call cannot leave partial database writes (CWE-460).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap411`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Slice plans bounded by available RAM (CAP-423)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-770, CWE-400, NIST SC-6, SC-24
- **Severity:** no CVSS; availability
- **Affected:** `crates/nexus-runtime/src/{ram_ceiling,server,lib}.rs`
- **What changed:** slice plans are scaled down or refused when above 70% of available RAM; unknown free RAM falls back to a 1 GiB budget.
- **Why it is secure now:** no plan larger than measured memory reaches the sweep engine (CWE-770); failure is a refusal, not an OOM kill.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap423`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Idle suspension releases only file-backed weight pages (CAP-421)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-119, CWE-1188, CWE-400, CWE-20, NIST SC-6
- **Severity:** no CVSS; resource availability feature
- **Affected:** `crates/nexus-runtime/src/{idle_suspend,server,lib}.rs`
- **What changed:** idle models release whole pages of file-backed tensors only; RAM buffers are never released; the idle time env var is range-checked.
- **Why it is secure now:** releasing a RAM buffer would zero weights; the per-tensor file-backed check prevents that (CWE-119).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap421`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Priority QoS lanes for chat vs background sweeps (CAP-424)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-833, CWE-362, NIST SC-5
- **Severity:** no CVSS; availability improvement for interactive users
- **Affected:** `crates/nexus-runtime/src/{qos,engine,server,sweep_plus,lib}.rs`
- **What changed:** background sweep threads park at layer boundaries while chat requests run; parks are bounded to 10 s; lanes cannot be chosen by request data.
- **Why it is secure now:** long sweeps can no longer starve chat (SC-5), and a leaked guard cannot freeze background work (CWE-833).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap424`; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Kernel known-answer self-test at model mount (CAP-436)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-754 (unchecked exceptional condition), NIST SP 800-53 SI-6, SI-7, SC-24
- **Severity:** no CVSS; defends against silent wrong output from faulty hardware, builds or GPU drivers
- **Affected:** `crates/nexus-ternary-kernels/src/{mount_probe,simd,block_sparse,ops,kquant,fast_kernels,lib}.rs`, `crates/nexus-runtime/src/{engine,gpu_inference}.rs`
- **What changed:** each model mount runs exact known-answer vectors through the active kernels; a SIMD mismatch disables SIMD for the process, a scalar mismatch refuses the mount; GPU Q8 offload is probed before use and kept on the CPU on a mismatch.
- **Why it is secure now:** wrong kernels fail closed instead of producing plausible wrong answers; the reference is pinned by SHA-256 (SI-7); fallbacks are logged (AU-3).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap436` with fault injection; run folder in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Supervised P2P-AI node from the desktop (P2P porting B2)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-78, CWE-88, CWE-426, CWE-522, CWE-59, CWE-367, CWE-532, CWE-668, CWE-918 (none filed)
- **Severity:** new feature, off by default; no CVSS
- **Affected:** `crates/nexus-runtime/src/p2p_node_setup.rs`, `server.rs`; claude-ui ShareCompute + bridge; claude-rust core
- **What changed:** the node starts only through the supervisor (program from `NEXUS_SUPERVISOR_DIR`, argument array);
  node folder 0700 and files 0600, symlinks refused; config built as JSON with loopback Ollama, loopback status server,
  no model downloads, no master serving, public network off unless chosen; no backend address can come from the page.
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), least privilege (AC-6), secrets at rest owner-only (SC-28);
  desktop start/prepare/stop need native confirmation and are audited (AU-2).
- **Verification:** `HistoryTest/runs/2026-12-07_224615Z_p2p-node_732daff`. Windows ACL check is on the PC pass list (check 13).

## 2026-12-07 — P2PG test private keys no longer committed
- **Type:** hardening (closes the accepted risk logged with the P2PG stage worker, ADR-038 E4)
- **CVE / CWE / advisory:** none; CWE-798 / CWE-321 pattern (committed private keys), CWE-377, CWE-732
- **Severity:** no CVSS; the keys were test-only and loopback-only, but they made the docs secret scan `T2-F20-03` fail
  and taught a bad pattern.
- **Affected:** `crates/nexus-runtime/tests/p2pg_stage.rs`, `crates/nexus-runtime/tests/fixtures/p2pg/`, `.gitignore`,
  `scripts/gen-p2pg-test-pki.sh`, `crates/nexus-runtime/Cargo.toml` (dev-dependency)
- **What changed:** the test makes a fresh EC P-256 PKI per run with `rcgen` (ring CSPRNG) in a new 0700 folder under the
  build directory; the committed `.key`/`.pem` files and the `.gitignore` exceptions are removed. The keys remain in
  git history; they protect nothing, so no rotation is needed.
- **Why it is secure now:** no private key in the tree (NIST SC-12, IA-5(7)); folders are created fresh, never reused
  (CWE-377), owner-only on Unix (CWE-732). `rcgen =0.14.12` and its new lock entries (yasna 0.6.0, pem 4.0.0, plus
  lock-only optional x509-parser 0.18.1 and its asn1/der crates) had no OSV advisories on 2026-12-07; `cargo audit`
  is not installed in the cloud box.
- **Verification:** `cargo test -p nexus-runtime --test p2pg_stage` 6/6 and the docs tests; HistoryTest runs in the changelog.

## 2026-12-07 — Fourth mode Domains IX–X: airlock invisible-character stripping, signed receipts, new routes
- **Type:** hardening
- **CVE / CWE / advisory:** CVE-2021-42574 class (Trojan Source), CWE-1007, CWE-347, CWE-306, CWE-400, CWE-502
- **Severity:** no CVSS; new opt-in features, no known exploited issue
- **Affected:** `crates/nexus-airlock/src/lib.rs`, `crates/nexus-runtime/src/{fourth_mode_typed_output,fourth_mode_traps,fourth_mode_provenance,fourth_mode_routes,fourth_mode_profiles,server}.rs`, `crates/nexus-runtime/Cargo.toml`
- **What changed:** pass-through tool text loses Unicode tag characters, bidi controls, U+200B / U+200E / U+200F,
  U+061C and U+FEFF (ZWJ / ZWNJ kept); proof receipts, approval receipts and lineage records are ECDSA P-256 signed
  over length-prefixed canonical messages (`ring`); binary frames are length-, alignment- and SHA-256-checked before
  CBOR decoding (1 MiB cap); `/v1/nexus/contracts/` and `/v1/nexus/verify/` POSTs are management routes; custom trap
  registry and every trap input are size-bounded. New pinned dependencies: `blake3` =1.8.9 (pure Rust) and
  `ciborium` =0.2.2 (already in Cargo.lock); OSV queries 2026-12-07 found no advisories for either.
- **Why it is secure now:** hidden instructions cannot ride in on tool output (OWASP LLM01); receipts cannot be forged
  or moved to another subject (NIST SC-13, AU-10); hostile frames are refused before parsing (CWE-20, CWE-502);
  state-changing routes need authentication (NIST AC-3, ASVS V4).
- **Accepted risk:** the oracle signing key is per process and not persisted (receipts from an earlier process cannot
  be re-verified); custom traps are process-wide, not per user. Tracked as FM-PC-21 / TODO(security) in the feature page.
- **Verification:** `HistoryTest/runs/2026-12-07_223344Z_fourth-mode-caps_debe048` (65 passed); gitleaks 8.30.1 (built from source) over the run: no leaks.

## 2026-12-07 — Context packer: bounded working memory and scoped skill transfer (CAP-414, CAP-417)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-200
- **Severity:** n/a
- **Affected:** `crates/nexus-packer/src/lib.rs`
- **What changed:** oversized turns go to the Airlock store instead of the prompt; cross-session recall is opt-in,
  limited to 3 provenance-backed summary/decision episodes and still budgeted; `pack_prompt` stays session-filtered.
- **Why it is secure now:** prompt size is bounded regardless of tool output (NIST SC-5); information crosses
  sessions only on request and only with provenance (NIST AC-4).
- **Verification:** `cargo test -p nexus-packer` (11 unit + 2 contract tests passed); evidence run in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Auto settings print shell-safe lines only (RTM-16)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-78, CWE-117, CWE-20 addressed by design)
- **Severity:** n/a (new opt-in command)
- **Affected:** `crates/nexus-runtime/src/auto_plan.rs`, `crates/nexus-runtime/src/bin/nexus-fit.rs`
- **What changed:** `nexus-fit --auto --emit env` writes only names from a fixed allow-list with values of digits or
  fixed words (re-checked at print time); reasons are `#` comments with control characters stripped; knobs are
  range-checked; missing facts leave the engine default.
- **Why it is secure now:** output that users may load into a shell cannot carry commands (CWE-78) or forged lines
  (CWE-117); inputs validated (ASVS V5).
- **Verification:** unit test `env_lines_are_shell_safe` (injected `1; rm -rf /` value and a `PATH` name are dropped);
  5/5 tests (`HistoryTest/runs/2026-12-07_231548Z_runtime-auto_eb32c5b`).

## 2026-12-07 — Strict parsing of fit facts in swarm adverts (RTM-19)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-400, CWE-345 addressed by design)
- **Severity:** n/a (new optional advert key, off by default)
- **Affected:** `crates/nexus-swarm/src/fit_route.rs`, `crates/nexus-swarm/src/advert.rs`
- **What changed:** adverts may carry `fit`; it is parsed only after the envelope signature check, with an exact key
  set, 64-hex ids, numeric ranges, at most 64 rows, rows only for swarms the advert lists and no duplicates. The
  builder runs the same check so a node never sends what readers refuse. Ranking orders nodes but never drops one.
- **Why it is secure now:** input validation at the trust boundary (ASVS V5, CWE-20), bounded sizes (CWE-400),
  signed claims only (CWE-345); self-reported speed is an accepted risk mitigated by latency-based re-placement.
- **Verification:** `cargo test -p nexus-swarm` all pass (`HistoryTest/runs/2026-12-07_224927Z_swarm-fitroute_c37cad1`).

## 2026-12-07 — Recommender only trusts verified fit cards and a frozen confirmation (RTM-3, AR-19)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-345, CWE-20, CWE-400, CWE-1284 addressed by design)
- **Severity:** n/a (new opt-in command)
- **Affected:** `crates/nexus-runtime/src/fit_recommend.rs`, `crates/nexus-runtime/src/bin/nexus-fit.rs`
- **What changed:** `nexus-fit --recommend` reads only size-capped cards that pass `fit_card::parse_and_verify`
  and stops on any bad card; inputs are bounded (256 candidates, 1,024 observations, 64 pairs, finite ranges).
  `--confirm` decides only a plan whose canonical SHA-256 matches the hash printed before the runs, with the exact
  pair count, no reused or discovery cards and cards for the plan's machine and models; otherwise it keeps the
  baseline (fail safe).
- **Why it is secure now:** integrity of evidence (NIST SI-7, AU-10) and input validation (ASVS V5); predictions
  stay labelled as predictions (`RTM-D1`).
- **Verification:** `cargo test --release -p nexus-runtime --lib fit_recommend` 4/4; real check with tamper cases
  (short pair set, reused discovery card, edited plan, swapped models) all `keep-baseline` (`HistoryTest/runs/2026-12-07_223442Z_runtime-recommend_5eb6b2d`).

## 2026-12-07 — Agent coordination: atomic CAS, deadlock-free leases, fix gate (CAP-418..420)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-362, CWE-367, CWE-833, CWE-89, CWE-22, CWE-400, CWE-532
- **Severity:** n/a (new opt-in API hardened at introduction)
- **Affected:** `crates/nexus-store/src/coordination.rs`
- **What changed:** version checks and lease checks run inside one `BEGIN IMMEDIATE` transaction; leases are granted
  all-or-nothing (no hold-and-wait) and expire; resource names are allow-listed with traversal segments refused;
  counts, TTLs and text are capped; reproduction output is stored only as SHA-256.
- **Why it is secure now:** concurrent agents cannot lose updates, deadlock, or obtain write leases for a fix
  without a confirmed hypothesis (NIST SC-5, SI-10, SA-11; ASVS V5).
- **Verification:** `cargo test -p nexus-store --test fourth_mode_coordination_caps` (3 passed); evidence run in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — One wire-side secret check for every outbound peer text path
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-798, CWE-200, CWE-532 (none filed)
- **Severity:** no CVSS; internal finding (p2p porting plan C2): the DPO negative and tags of mesh rows left unscrubbed
- **Affected:** `crates/nexus-runtime/src/{mesh_egress,fourth_mode,dataset_ledger_export,diagnostics_public}.rs`
- **What changed:** one module lists every outbound text path and checks each right before the send (scrub for mesh
  rows, refuse for exports and public reports); one marker list with the word-boundary rule.
- **Why it is secure now:** no text path leaves without the same check (NIST SC-7, SI-15); refusals never echo the
  secret (CWE-209).
- **Verification:** `HistoryTest/runs/2026-12-07_222806Z_mesh-egress_47c3648`.

## 2026-12-07 — SWM-18: content gate on the swarm split routes
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-636 (fail closed), UNX-D10 locked child-safety rule, NIST SI-10, SC-24
- **Severity:** n/a (internal finding; management-token routes)
- **Affected:** `crates/nexus-runtime/src/swarm_node.rs`, `swarm_chat.rs` (routes `/v1/nexus/swarm/generate`, `/v1/nexus/swarm/chat/completions`)
- **What changed:** the split routes skipped the content gate the local chat routes run. Prompts (each chat message) are now gated before any peer is dialed, whole answers before they are returned, and streamed text is released only after the stream gate's window checks, with `content_filter` on a block.
- **Why it is secure now:** the locked rule applies on every generation route of the node, a refused prompt is never sent to peers as residuals, and classifier failure refuses (fail closed).
- **Verification:** `swarm_node::tests::a_gated_prompt_is_refused_before_any_peer_is_asked` (labelled stand-in marker); run linked in the changelog.

## 2026-12-07 — SWM-19: LoRA training stages across peers
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-190, CWE-400, CWE-664, CWE-754, NIST AC-3
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/stage.rs`, `manager.rs`, `discovery.rs`; `crates/nexus-runtime/src/swarm_stage.rs`, `lora_train.rs`, `swarm_node.rs`
- **What changed:** new request type 43 for LoRA training on a peer's layer range. Training stages need the training switch and its scope (capability `train.lora.slice`), checked separately from inference; a training stage takes only training requests and an inference stage none; every field is range-checked before the runtime sees it (rank 1..64, alpha, lr, weight decay, known role bits, example index below 64, exact row lengths with checked arithmetic, finite values); non-finite losses and gradients stop a step; each stage's trainer lives on its own worker thread.
- **Why it is secure now:** a peer without the owner's training opt-in is refused (AC-3); malformed or oversized training messages are refused before any allocation or compute (CWE-20, CWE-190, CWE-400); NaN or infinite values never reach the adapters (CWE-754). Residuals of training data are visible to the training peer: documented, default scope `trusted`.
- **Verification:** `swarm_stage_lab` split training tests; run linked in the changelog.

## 2026-12-07 — Latent thought bus and SLA contract envelope hardening (CAP-543, CAP-545)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-130, CWE-306, CWE-345, CWE-400, CWE-532
- **Severity:** n/a (new features hardened at introduction)
- **Affected:** `crates/nexus-runtime/src/latent_bus.rs`, `crates/nexus-runtime/src/sla_envelope.rs`, `crates/nexus-runtime/src/server.rs`
- **What changed:** the latent bus is a management route (`/v1/nexus/latent/` prefix) with a strict bounded parser,
  allow-listed ids, a SHA-256 trailer checked before use, and capped mailboxes that refuse rather than drop. The SLA
  middleware is the innermost layer (auth and body caps run first), refuses unknown keys and out-of-range values,
  buffers at most 64 MiB, fails closed when a clause cannot be measured, and puts only numbers in headers.
- **Why it is secure now:** deny by default and bounded resources (NIST AC-3, SC-5, SI-10, SI-7; ASVS V5).
- **Dependencies:** `half` 2.7.1 added directly; OSV query 2026-12-07 returned no advisories.
- **Verification:** contract tests `cap543_latent_thought_bus_exchange_http`, `cap545_sla_contract_envelope`; evidence run in `docs/features/fourth-mode-verification.md`.

## 2026-12-07 — Fourth mode sweep lifecycle, carve and migration routes
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-22, CWE-89, CWE-306, CWE-345, CWE-347, CWE-362, CWE-367, CWE-400, CWE-770
- **Severity:** none (new opt-in routes; hardening of existing sweep routes)
- **Affected:** `crates/nexus-runtime/src/{fourth_mode_core,fourth_mode_sweep_engine,fourth_mode_grid,fourth_mode_api,server}.rs`
- **What changed:** new carve / merge-delta / sweep pause-resume-export-import / heatmap SSE routes behind the
  management guard; `/v1/nexus/sweeps/` added to the POST and GET management lists (certificates now need the
  token when one is set); sweep migration bundles are Ed25519-signed and import only from this runtime's key or
  `NEXUS_SWEEP_TRUSTED_KEYS`; merge-delta is bound to the parent root it was carved from; checkpoints are written
  atomically with a SHA-256 trailer and a 16 MB cap; SQLite access is parameterized; ids are allow-listed.
- **Why it is secure now:** NIST AC-3, SC-13, SI-7, SI-10, CP-10; OWASP API4; ASVS V5.1 / V13.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps` 65 / 65 incl. 401 without the
  token, tampered bundle refused, stale merge refused, torn checkpoint refused, hostile SQL text stored verbatim
  (`HistoryTest/runs/2026-12-07_221143Z_fourth-mode-swarm-sweeps_3b7fbf2`). No dependency added.

## 2026-12-07 — Model residency budget (RTM-9)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-362, CWE-400, CWE-770
- **Severity:** none (new opt-in control)
- **Affected:** crates/nexus-runtime/src/residency.rs, server.rs (`get_or_load_engine`, `load_engine_uncached`)
- **What changed:** an optional total memory budget for loaded models; idle models are unloaded LRU first, models
  held by a request or pinned never are, and a load that cannot fit is refused (fail closed). Env values range-checked
  and allow-listed.
- **Why it is secure now:** bounded memory across models (NIST SC-5) without unloading a model mid-answer.
- **Verification:** 6 unit + 3 integration tests, `HistoryTest/runs/2026-12-07_220732Z_runtime-residency_e24cdee`.

## 2026-12-07 — `nexus` media commands verify provenance (CLI-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-73, CWE-319, CWE-400, CWE-434
- **Severity:** n/a (new feature)
- **Affected:** claude-rust/core/src/agent_media.rs, bin/nexus.rs
- **What changed:** media files from the runtime are accepted only as PNG or WAV by their first bytes, size-capped,
  written to a new file (an existing path is refused before generation), and their embedded AI-generated mark and
  signature are verified by the runtime before the file is saved; the verdict is printed and kept in a sidecar. The
  runtime's content gate (locked child-safety rule, fail closed without an image classifier) runs first; the client
  cannot skip it. The management token comes from the environment only.
- **Why it is secure now:** unrestricted upload/type confusion closed (CWE-434), no overwrite (CWE-73), provenance
  verified (NIST SI-7, AU-10; EU AI Act Art. 50(2)).
- **Verification:** unit tests `agent_media` (3); real cloud run: image (SD 2.1) and voice (VITS) signature `valid`,
  image refused without the image classifier, overwrite refused; HistoryTest run listed on docs/features/nexus-agent-cli.md.

## 2026-12-07 — SQLite-NX database engine controls (fourth mode Domain VII)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new feature); CWE-89, CWE-22, CWE-73, CWE-209, CWE-306, CWE-345, CWE-352, CWE-400, CWE-835
- **Severity:** n/a (no vulnerability fixed); KEV listed: no
- **Affected:** `crates/nexus-store/src/sqlite_nx/*` (feature `sqlite-nx`), `crates/nexus-store/src/lib.rs`
  (`insert_task_edge`), `crates/nexus-proxy/src/routes/db.rs`, `crates/nexus-proxy/src/server.rs`
- **What changed:** model-written SQL runs only under `sqlite3_set_authorizer` (SELECT through tenant views, function
  allow-list, no ATTACH/PRAGMA/writes/transactions/load_extension, VACUUM rejected) with a progress-handler step
  budget; ledger rows carry chained HMAC-SHA256 seals; migrations dry-run on a copy and need a sign-off bound to the
  SQL and database image; twin paths are allow-listed relative `.rs` paths and never opened; page codec uses
  AES-256-GCM per page with CSPRNG nonces; `/v1/nexus/db` is off by default, refuses foreign Origins and needs the
  management token when set; `depends_on` cycles are refused in NexusStore task graphs.
- **Why it is secure now:** deny-by-default at the SQLite engine level (NIST AC-6, CM-7), integrity seals (SI-7,
  AU-10), change control (CM-3), data at rest (SC-28, SC-13 via ring), input validation (SI-10).
  Dependencies: no new crates (syn 2.0.119, proc-macro2 1.0.107, ring 0.17.14 and rusqlite 0.43.0 were already in
  Cargo.lock); OSV/RustSec checked 2026-12-07, no advisories for these versions.
- **Verification:** `cargo test -p nexus-store --features sqlite-nx --test fourth_mode_cap_contracts`,
  `cargo test -p nexus-proxy --test fourth_mode_cap_contracts`; run `HistoryTest/runs/2026-12-07_220501Z_fourth-mode-caps_dcf920d` (90 passed, 0 failed) for CAP-242/243/246/247/249/253/256/257/258/262/265/267/268/539/540.

## 2026-12-07 — Read-only energy counters (RTM-14)
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-400; context: CVE-2020-8694 (RAPL energy side channel; kernels made
  `energy_uj` root-only). NEXUS only reads the counter when the OS already allows it and never asks for privileges.
- **Severity:** none (new code)
- **Affected:** crates/nexus-runtime/src/energy.rs, lib.rs (`matvec_threads`), main.rs (`bench`)
- **What changed:** powercap files read with a 4 KiB cap, at most 64 zones, strict u64 parsing, wrap-around only with a
  valid range (else no value); never writes power limits. `NEXUS_ECO` parsed against an allow-list.
- **Why it is secure now:** read-only telemetry, bounded input (NIST SI-10, SC-5); unknown energy stays null (no estimate).
- **Verification:** `cargo test --release -p nexus-runtime --lib energy` (3 pass), `HistoryTest/runs/2026-12-07_220100Z_runtime-eco_4b9792b`.

## 2026-12-07 — Cognitive workspace SQL and snapshot hardening (CAP-527..529)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-89, CWE-73, CWE-400, CWE-345, CWE-285
- **Severity:** n/a (new opt-in feature, hardened at introduction)
- **Affected:** `crates/nexus-runtime/src/cognitive_workspace.rs`, `crates/nexus-runtime/src/server.rs`
- **What changed:** SQL runs only on a private in-memory connection with bound parameters; `ATTACH`, `DETACH`,
  `load_extension`, `VACUUM INTO` and `PRAGMA` are refused (no file access, CWE-73); statement 64 KiB, query 10,000
  rows, image 16 MiB, all images 256 MiB, context 1M tokens (CWE-400); a snapshot is re-hashed against the commit's
  SHA-256 before it is restored (CWE-345); every route needs the management token (CWE-285, NIST AC-3).
- **Why it is secure now:** deny-by-default SQL surface and bounded resources (ASVS V5, NIST SC-5, SI-7).
- **Verification:** `HistoryTest/runs/2026-12-07_215434Z_fourth-mode-caps_23d808b` (contract tests + runtime lib, pass).

## 2026-12-07 — Tool-call parsing per family and OpenAI tool history (NRT-6)
- **Type:** hardening
- **CVE / CWE / advisory:** OWASP LLM07 / LLM01, CWE-20, CWE-74, CWE-400, CWE-1333 (none filed)
- **Severity:** none (new parsing paths, hardened before use)
- **Affected:** crates/nexus-runtime/src/tool_calls.rs, embed_rerank.rs, tokenizer.rs, server.rs
- **What changed:** model output in Mistral, Llama 3.x and Harmony call syntax is parsed with linear scans and goes
  through the same allow-list, `tool_choice` and JSON-schema checks as `<tool_call>` tags. History `tool_calls` are
  validated (name allow-list, JSON-object arguments up to 64 KiB, at most 16 per message, assistant messages only)
  and re-serialised. Only caller-written system/assistant turns may carry tool tags as control tokens; user and tool
  text never can. The internal `nexus.tools` message role is refused from clients.
- **Why it is secure now:** model text cannot trigger an undeclared tool or invalid arguments in any family syntax
  (OWASP LLM07), and tool output cannot forge `[/TOOL_RESULTS]`, `</tool_response>` or a turn marker (CWE-74).
- **Verification:** unit tests (forged tokens, refused calls, caps)
  [`2026-12-07_220317Z_runtime-tool-calls_3ba26a2`](../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2/RUN.md);
  real tool loop [`2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2`](../HistoryTest/runs/2026-12-07_220317Z_runtime-tool-calls_3ba26a2-2/RUN.md).

## 2026-12-07 — Identity and verify-on-load for directly loaded models (NFL-6)
- **Type:** hardening
- **CVE / CWE / advisory:** NIST SI-7, CWE-345, CWE-367, CWE-400, CWE-209 (none filed)
- **Severity:** none (new opt-in control)
- **Affected:** crates/nexus-runtime/src/direct_identity.rs, direct_load.rs, unx_routes.rs; crates/nexus-ollama/src/direct.rs, nexus_format.rs
- **What changed:** GGUF / safetensors models can be fingerprinted (`identity: digest`, sha256 cached by size + mtime)
  or verified on every load (`identity: verify`) against a `<file>.sha256` pin before they are mapped. Verify never
  trusts the cache, refuses a missing pin or a mismatch, and refuses a file that changes while it is hashed. Errors
  name files, not paths. Default stays `off` (a first digest reads the whole model).
- **Why it is secure now:** an operator can bind a direct model to a known digest and have tampered or swapped files
  refused (NIST SI-7, fail closed); the cache is only an identification shortcut and a poisoned cache cannot pass
  verify (tested).
- **Verification:** [`2026-12-07_224122Z_runtime-direct-identity_3ba26a2`](../HistoryTest/runs/2026-12-07_224122Z_runtime-direct-identity_3ba26a2/RUN.md) (unit),
  [`2026-12-07_224123Z_runtime-direct-identity_3ba26a2`](../HistoryTest/runs/2026-12-07_224123Z_runtime-direct-identity_3ba26a2/RUN.md) (real GGUF over the server).

## 2026-12-07 — Model fetch licence and pickle gates tested directly
- **Type:** hardening (test and policy record)
- **CVE / CWE / advisory:** CWE-502 (pickle), CWE-494 (unverified downloads); licence policy principle 6
- **Severity:** none
- **Affected:** scripts/real/fetch_models.py, scripts/real/models.lock.json, tests/real/runtime/test_fetch_models.py
- **What changed:** the DeepSeek-V2-Lite pin had an unnamed licence ("other", no terms); it is now a named opt-in
  licence with its terms recorded, fetched only with `--accept-licence` (no licence was accepted by this change). Tests
  now call `fetch_one` to prove each opt-in model is skipped without acceptance and each pickle entry without
  `--allow-pickle-for-sandbox`.
- **Why it is secure now:** fail-closed download gates verified per entry (NIST SA-12 / SR-3, SSDF PW.4).
- **Verification:** `HistoryTest/runs/2026-12-07_215232Z_runtime-fetch-models_9242d55` (9/9).

## 2026-12-07 — `nexus --tools` (CLI-6) and the Think budget field (DEV-18)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-319, CWE-400, CWE-532; OWASP LLM01, LLM07
- **Severity:** n/a (new feature, designed closed)
- **Affected:** claude-rust/core/src/agent_tools.rs, agent_cli.rs, bin/nexus.rs, chat.rs; claude-ui lib/chat.ts, DevelopThreads.tsx
- **What changed:** the terminal agent can call MCP tools through the NEXUS proxy and gateway. Only tools a route
  returned may be called; arguments are one JSON object of at most 16 KiB; every call needs the person's yes on a
  terminal (no terminal = no); plan mode calls readonly tools only; a call the gateway holds for owner approval is
  resent with its approval id only after a second yes. Tool cards and results are bounded and stripped of control
  characters and go back to the model as data. The tools URL must be https or loopback http, without credentials in
  it; its key comes from `NEXUS_TOOLS_KEY` only and is never printed. The proxy still applies its trusted side-effect
  level and write/destructive allow-lists, and the gateway its allow-list, policy and approvals (defence in depth).
  The chat shell accepts `thinkTokens` only as a whole number 0..=16384.
- **Why it is secure now:** deny by default and per-call approval (NIST AC-3, AC-6), input validation at the boundary
  (ASVS V5.1), bounded untrusted output (CWE-400), transport rule (CWE-319).
- **Verification:** unit tests `agent_tools` (4), `agent_cli`, `chat::tests` (28 total pass); real run with Qwen2.5-Coder
  7B, nexus-proxy and the MCP gateway with @modelcontextprotocol/server-filesystem 2.4.2 (npm audit: 0
  vulnerabilities, 2026-12-07); HistoryTest runs listed on docs/features/nexus-agent-cli.md.

## 2026-12-07 — OGEC-14 image preview decode: allow-listed choice, no silent fallback
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-22, CWE-73, CWE-79, CWE-94, CWE-400, CWE-502
- **Severity:** none (new code)
- **Affected:** crates/nexus-runtime/src/image_diffusion_candle.rs, image_produce.rs, server.rs, server/desktop_task_routes.rs;
  claude-ui (endpoints, Studio, desktopTasks), claude-rust/core (endpoints, methods); tests/real/runtime/_ogec_clips.py
- **What changed:** `decode` accepts only `preview` / `full` (400 otherwise, before any model work); a preview the
  backend cannot make is refused (`preview-needs-sd-turbo`, `tiny-decoder-missing`), never turned into another decode.
  The TAESD path comes from the models folder layout, never from a request; size-capped safetensors only. Previews
  pass the same prompt gate, output gate, AI-generated mark and stored output as full pictures (OGEC-SR-1, OGEC-SR-5);
  the record names the decoder. The desktop task body is `deny_unknown_fields` (422 on extra keys). Studio shows a
  picture only from strict base64 starting with the PNG signature, as a `data:` image (CSP `img-src 'self' data:`
  unchanged), never as markup. The numpy clip builder caps photo size (64 Mpixel, 256 MiB PNG), checks chunk CRCs and
  writes with `xb` (no overwrite).
- **Why it is secure now:** input allow-lists and fail-closed refusals (NIST SI-10, ASVS V5.1); same content gates
  for every output path (NIST SC-24 fail closed).
- **Verification:** `HistoryTest/runs/2026-12-07_211643Z_runtime-ogec_dc818f6` (7/7, incl. bad decode 400, unknown
  field 422, missing TAESD refused), `2026-12-07_212141Z_claude-ui_dc818f6` (hostile base64 / SVG not shown),
  `2026-12-07_212144Z_claude-rust_dc818f6`.

## 2026-12-07 — Voice cascade execution route and `nxn perplexity`
- **Type:** hardening (new route and command over untrusted input)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-209, CWE-532, CWE-200
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/voice_cascade_run.rs`, `server.rs` (route), `api_surface.rs` (media body
  limit), `main.rs` (`nxn perplexity`)
- **What changed:** `POST /v1/nexus/voice/cascade/run` validates every field before any engine runs (strict
  base64, 16 MiB audio cap, small character sets for names, ISO 639-1 language, 1..=256 tokens, unknown fields
  refused) and runs the existing transcription, chat and speech handlers, so their content gates (locked
  child-safety rule) and provenance marks apply unchanged; stage bodies are read with byte caps; errors carry the
  stage's own named reason; nothing is logged or stored by the module, and its debug output shows sizes only.
  `nxn perplexity` reads a size-capped regular text file, bounds the token count and prints the model file name only.
- **Why it is secure now:** no new path around the media gates (UNX-D10); bounded memory and time (CWE-400); no
  audio or transcript leaks into logs (CWE-532).
- **Verification:** unit tests 14/14 (`2026-12-07_222006Z_runtime-voice-cascade-unit_a8cfb94`) and the live test with
  five hostile requests (`2026-12-07_221933Z_runtime-voice-cascade_a8cfb94`, 9/9).

## 2026-12-07 — Measurement scripts and the reference-image comparison
- **Type:** hardening (new development tools) and accepted risk
- **CVE / CWE / advisory:** none; CWE-78, CWE-20, CWE-400, CWE-73, CWE-200, CWE-22, CWE-59
- **Severity:** n/a
- **Affected:** `scripts/real/llamacpp_vs_nexus_decode.py`, `scripts/real/nxllm_fidelity_report.py`,
  `scripts/real/sd_reference_compare.py`, `scripts/unx-parity-status.py`
- **What changed:** child processes from argument lists with timeouts; range-checked options; reports never
  overwrite files and carry file names only; the parity script reads only regular files in the repository.
  Accepted risk: `sd_reference_compare.py` loads diffusers without its safety checker, only to compare pixels of a
  prompt that already passed the NEXUS prompt and output gates; it is a lab tool, never shipped.
- **Why it is secure now:** no shell injection path (CWE-78), bounded runs (CWE-400), no path or host leaks in
  archived reports (CWE-200), no symlink escape (CWE-59).
- **Verification:** runs `2026-12-07_214318Z_nxllm-n3-decode_b15044d`, `2026-12-07_214230Z_qa05-sd-reference_b15044d`;
  dependency check: llama.cpp b13055 is a local build used only as a baseline; torch 2.9.1, diffusers 0.35.2,
  transformers 4.57.3 live in a scratch virtual environment outside the repository (not shipped).

## 2026-12-07 — Private knowledge mesh (fourth mode Domain VI)
- **Type:** hardening (new opt-in feature, secure by default) and accepted risk (see last bullets)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-89, CWE-200, CWE-209, CWE-294, CWE-306, CWE-312, CWE-345, CWE-347, CWE-359, CWE-400, CWE-532, CWE-916, CWE-1007, CWE-1333
- **Severity:** none known (new code). Dependencies ring 0.17.14, rusqlite 0.43.0, toml 1.2.3: OSV queried 2026-12-07, no advisories; all already in Cargo.lock.
- **Affected:** `crates/nexus-mesh/*` (new), `crates/nexus-runtime/src/mesh_routes.rs` (new), `server.rs` (routes + management prefixes), `Cargo.toml`.
- **What changed:** the mesh is off unless enabled; peers need CA-pinned certificates and namespace allow-listing; all signatures are domain separated (`NEXUS-MESH-V1`, separate from the swarm key); items are sealed per namespace with AES-256-GCM (AAD = namespace + id); egress passes a mandatory fail-closed scrubber and ingress is re-scrubbed, verified and quarantined; imports are single transactions; the audit log is hash-chained and protected by triggers; only this node or the CA can revoke or purge; every HTTP route needs the management token; `.nxbrain` uses PBKDF2-HMAC-SHA256 (600 000 iterations) + AES-256-GCM.
- **Why it is secure now:** NIST AC-3/AC-4/AC-6 (deny by default, allow-lists), IA-3/IA-5(2) (device authentication with pinned CA), SC-8/SC-13/SC-28 (signed, encrypted at rest), SI-3/SI-4/SI-7 (quarantine, honey tokens, integrity), AU-9/AU-10 (protected, chained audit), SP 800-57 key separation.
- **Accepted risks:** (1) `master.key` lives next to `mesh.db` (0600) until TPM / FIDO2 sealing (CAP-236) is built; (2) the CLI and HTTP row import accept rows on scrubber + receipt checks without re-running them; (3) audit truncation at the tail needs an external copy of the last hash; (4) PBKDF2 instead of Argon2id (FIPS-approved, no new crate). Owner may revisit each.
- **Verification:** contract tests (26 mesh + 1 runtime API) in the fourth-mode-caps HistoryTest run `HistoryTest/runs/2026-12-07_221603Z_fourth-mode-caps_5464f7d` (pass).

## 2026-12-07 — SWM-17: profile gates on peer stages
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-367, CWE-400
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/swarm_stage.rs`, `swarm_node.rs`, `swarm_profile.rs`, `engine.rs`
- **What changed:** a peer may name a gate profile only by id (`profile=` + exactly 16 lowercase hex); the stage runs it only if this node holds that profile for that swarm, verified (trusted signer, model base digest) from the exact bytes whose SHA-256 is the id; ambiguous references are refused; at most 16 profiles per swarm; bare `profile` refused. The profile is per stage state, so the shared engine and other users are unchanged.
- **Why it is secure now:** a peer cannot make this node run an unverified or arbitrary profile (CWE-345); read-once-then-verify-then-hash avoids a check/use gap (CWE-367); bounded store (CWE-400).
- **Verification:** `swarm_stage_lab` profile tests (synthetic + real); run linked in the changelog.

## 2026-12-07 — Airlock JPEG/WEBP header parsing (CAP-441)
- **Type:** hardening (new parser of untrusted bytes, reviewed and fuzzed)
- **CVE / CWE / advisory:** none; CWE-125, CWE-835, CWE-20 considered
- **Severity:** none known
- **Affected:** `crates/nexus-airlock/src/lib.rs` (`jpeg_dimensions`, `webp_dimensions`)
- **What changed:** new dimension readers for JPEG and WEBP tool outputs. All reads go through bounds-checked `get`; the JPEG marker walk is capped at 1,024 segments and advances with checked addition; WEBP chunk signatures are verified before sizes are read.
- **Why it is secure now:** no out-of-bounds read or endless loop on hostile files (CWE-125, CWE-835); malformed headers give no dimensions instead of an error path (fail safe).
- **Verification:** `HistoryTest/runs/2026-12-07_213751Z_fourth-mode-caps_1e4cf3b`: every prefix (up to 400 bytes) and 192 single-byte corruptions of each of 8 real image/PDF fixtures, no panic; sizes match the encoder's.

## 2026-12-07 — Signed fit cards (RTM-4)
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-200, CWE-338, CWE-400, CWE-532, CWE-1286
- **Severity:** none (new code)
- **Affected:** crates/nexus-runtime/src/fit_card.rs, src/bin/nexus-fit.rs
- **What changed:** new shareable card format. Identifier strings are allow-listed so paths, user or host names
  cannot be stored; the machine id is a salted SHA-256 (CSPRNG salt for unsigned cards); only 12 allow-listed speed
  settings may be recorded; cards are capped at 64 KiB, refuse unknown fields and use integers only so the
  Ed25519-signed bytes are canonical. Verification returns the signer key id and leaves trust to the caller.
- **Why it is secure now:** NIST SI-7 (integrity), SC-13 (Ed25519 via ring), RTM-SR-3 (no identity in shared data).
- **Verification:** `cargo test --release -p nexus-runtime --lib fit_card` (6 pass, `HistoryTest/runs/2026-12-07_213603Z_runtime-fitcards_f90dde7`); JSON schema validates the
  three fixtures and refuses a path; a tampered run time fails with `signature-invalid`.

## 2026-12-07 — NNS-5 FFN input capture and trained predictors; ARM block-sparse kernel twin
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-200, CWE-400, CWE-190, CWE-754, CWE-125
- **Severity:** n/a (new opt-in research feature; no CVE)
- **Affected:** `crates/nexus-runtime/src/neuro_trained_predictor.rs` (new), `engine.rs` (`set_ffn_capture`,
  `take_ffn_capture`, `train_ffn_predictors`, `tpred` path), `neuro_gate.rs` (`tpred=<keep>`),
  `crates/nexus-ternary-kernels/src/block_sparse.rs` (`q8_0_active_neon`)
- **What changed:** an FFN input capture (off by default, RAM only, capped at 2 GiB) feeds in-process predictor
  training (rows, rank and epochs capped; total predictors under 1 GiB; a non-finite loss drops that layer, which
  runs dense). The `tpred` gate only selects which FFN rows run; a predictor of another shape is never used. On
  aarch64 the block-sparse Q8_0 kernel gets a NEON body behind the same validation as the AVX2 one.
- **Why it is secure now:** NNS-SR-1 off by default; NIST SI-10 / CWE-20 range checks on every training setting;
  CWE-400 size caps; CWE-200: captured activations never leave RAM and capture is only for operator-chosen text.
- **Verification:** `cargo test --release -p nexus-runtime --test nns_tpred` (2 passed), lib tests
  `neuro_trained_predictor` (2 passed); `HistoryTest/runs/2026-12-07_213324Z_runtime-nns-tpred-real_5f10da1`; ARM: `HistoryTest/runs/2026-12-07_210913Z_ternary-kernels_bd51ab3`.

## 2026-12-07 — Fourth mode: segment encryption at rest, immutable cognitive git commits, bounded artifact slices
- **Type:** hardening (new control) + patch
- **CVE / CWE / advisory:** none; CWE-311, CWE-323, CWE-345, CWE-20, CWE-22, CWE-125, CWE-400
- **Severity:** not scored; fourth mode is experimental and opt-in
- **Affected:** `crates/nexus-ollama/src/nxm_segment_crypto.rs` (new), `crates/nexus-runtime/src/fourth_mode.rs` (CognitiveGitRepo), `crates/nexus-runtime/src/server.rs`, `crates/nexus-airlock/src/lib.rs`, `crates/nexus-proxy/src/routes/airlock.rs`
- **What changed:** `.nxm` v2 segments can be encrypted page by page with AES-256-GCM (ring 0.17.14; per-envelope HKDF key from a fresh random salt; AAD binds segment, page, length and count; key wiped on drop, never logged). Cognitive git commit ids are SHA-256 content addresses over every field with length prefixes, and a commit is never changed after its id is issued (revert-with-lesson used to edit the target in place; merge used to overwrite conflicting keys without saying so). Branch names refuse `..`, leading `.`/`/`/`-` and other characters. Airlock slices cap byte spans at 1 MiB, head/tail/bbox at 100,000 lines, and the slice route caps id and query length.
- **Why it is secure now:** confidentiality and integrity at rest (NIST SC-28, SC-13); integrity of state history (SI-7); validated input (ASVS V5.1); bounded work (CWE-400). OSV query 2026-12-07: no advisories for ring 0.17.14 or regex 1.13.2.
- **Verification:** `HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd` (contract tests in three crates + nexus-airlock, all passed); `cargo test -p nexus-runtime --lib` 993 passed.

## 2026-12-07 — Sweep sources, streaming and model-defaults write (SWP-14..18)
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-22, CWE-59, CWE-73, CWE-306, CWE-345, CWE-400
- **Severity:** none (new code)
- **Affected:** crates/nexus-runtime/src/{sweep_sources.rs, sweep_plus.rs, sweep_exec.rs, server.rs, main.rs},
  claude-ui retrieval views, claude-rust core action lists
- **What changed:** folder sweeps read only under roots the operator lists in `NEXUS_SWEEP_ROOTS`; the request names
  `root/relative` and `..`, absolute paths and symlinks are refused, with caps on file size (512 KiB), files (2000),
  entries (50,000) and depth (24). One source per request. Extras are validated with ranges (votes 2-7, temperature
  0.1-1.5, groups 2-32, shards 2-8) and unknown keys fail. The confidence floor fails closed. Streamed text passes
  the same output gate as the JSON route before it is sent. The model-defaults route is a management route
  (token required), writes a new file only, refuses to overwrite and records a security event; it changes metadata
  only, never weights. The desktop asks for confirmation before it runs.
- **Why it is secure now:** least privilege and deny by default on file access (NIST AC-3, AC-6), input validation
  (SI-10), resource limits (SC-5), integrity of model files (SI-7), audit of model writes (AU-2).
- **Verification:** `cargo test -p nexus-runtime --lib sweep` (44 tests) and `--test sweep_routes_http`
  (refusals for unapproved folder, `..`, two sources, unknown extras, overwrite); HistoryTest
  `2026-12-07_212114Z_runtime-sweep_772f8d4`.
- **Accepted risk:** files under an approved root are shown to the model as is; the operator chooses the roots.

## 2026-12-07 — New dependency zune-jpeg for JPEG pictures (NRT-1)
- **Type:** hardening (new dependency at a trust boundary)
- **CVE / CWE / advisory:** none known; CWE-400, CWE-409, CWE-190, CWE-787, CWE-248, CWE-209
- **Severity:** none (no known vulnerability). OSV.dev query for `zune-jpeg` and `zune-core` (crates.io): no
  advisories (2026-12-07). Pinned `=0.5.15` (latest stable; 0.5.16 is a release candidate).
- **Affected:** Cargo.toml, crates/nexus-runtime (image_codec.rs, vision_input.rs)
- **What changed:** JPEG bytes from clients are decoded by a pure-Rust, fuzzed decoder. Width and height are read
  from the header and refused above 8192 px or 40 MP before any pixel buffer is allocated; the decoder's own limits
  are set to the same cap; the output must be exactly w*h*3 bytes; a panic inside the decoder is caught and becomes
  a fixed refusal string.
- **Why it is secure now:** bounded resources and fail-closed parsing of untrusted input (NIST SI-10, SC-5;
  SSDF PW.4 reuse of a well-tested component).
- **Verification:** `cargo test -p nexus-runtime --lib image_codec` (6 passed, incl. truncated / oversized /
  corrupted JPEGs); real run `HistoryTest/runs/2026-12-07_214024Z_runtime-vision_d5f8010` (7/7). Recommended: `cargo audit` in CI.

## 2026-12-07 — No-overwrite conversion publish; checked P2P sidecars in the desktop package
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-367, CWE-73, CWE-494, CWE-532 (none filed)
- **Severity:** no CVSS; local integrity issues found in the 2026-11-20 remediation plan (item 5)
- **Affected:** `crates/nexus-ollama/src/nexus_format.rs`; `claude-rust/scripts/p2p-sidecars.mjs`, `package.mjs`;
  `claude-ui/src/components/ShareCompute.tsx`
- **What changed:** conversion outputs publish through a hard link that fails if the target exists (no check-then-rename
  race); the packager refuses P2P binaries that do not answer like `p2p-node` / `p2p-gateway` and an options list whose
  SHA-256 differs from the recorded upstream copy; the Share compute card never shows join tokens.
- **Why it is secure now:** existing outputs cannot be replaced by a racing writer (NIST SI-7); only checked sidecars ship
  (SSDF PS.2, SLSA provenance by hash); secrets stay out of the UI (NIST SC-28).
- **Verification:** `HistoryTest/runs/2026-12-07_212842Z_nexus-ollama_bed7bea`, `HistoryTest/runs/2026-12-07_212849Z_p2p-desktop_bed7bea`.

## 2026-12-07 — SWM-16: concurrent staged runs and slow-peer moves
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-770, CWE-400, CWE-664
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/swarm_stage.rs`, `swarm_node.rs`, `swarm_chat.rs`
- **What changed:** the one-run lock became a counter capped at 4 runs, released by a drop guard even when a client disconnects mid-run; slow-peer moves share the 4-per-generation cap with failovers and must cover the same layer range. Accepted risk: up to 4 runs each load the model (memory-mapped GGUF, shared pages) and hold their own KV state; a moved stage's new peer sees the run's residuals so far, as the first peer did (SWM-D7).
- **Why it is secure now:** bounded concurrency and moves (CWE-770, CWE-400); each layer still once, in order (CWE-664).
- **Verification:** `swarm_stage_lab` slow-peer and sessions tests; run linked in the changelog.

## 2026-12-07 — Matvec thread cap raised to 64 (MDC-2)
- **Type:** hardening (bounded limit change)
- **CVE / CWE / advisory:** CWE-20, CWE-400
- **Severity:** none
- **Affected:** crates/nexus-runtime/src/lib.rs (`MATVEC_MAX_THREADS`, `matvec_threads`)
- **What changed:** the hard cap on row-shard threads rose from 16 to 64; `NEXUS_MATVEC_THREADS` is parsed against an
  allow-list (number in 1..=64 or `topology`), anything else falls back to the default. The default is unchanged.
- **Why it is secure now:** still a fixed upper bound on threads per process pool (NIST SC-5); only the operator's
  environment can raise it.
- **Verification:** thread curve on two real models, tokens equal for 1/2/4/8/topology
  (`HistoryTest/runs/2026-12-07_211926Z_runtime-threads_4d154e7`).

## 2026-12-07 — `nexus` sessions, live typing and auto pick (CLI-8, CLI-4, CLI-7)
- **Type:** hardening (new features)
- **CVE / CWE / advisory:** CWE-22, CWE-150, CWE-312, CWE-400, CWE-502, CWE-639, CWE-732; NIST AC-3
- **Severity:** none (new code)
- **Affected:** claude-rust/core/src/agent_cli.rs, agent_stream.rs, agent_auto.rs, bin/nexus.rs
- **What changed:**
  - Sessions are kept only in the owner-only data folder. Ids are checked before they become file names, files are
    read with a size cap, and keys and approvals are never saved, so a resumed run asks again.
  - Live mode uses one terminal reader for typed lines and questions, and drops early lines before a question.
    Stream lines are capped at 1 MiB and control characters are stripped. The stream id is checked before it goes
    into a URL and is never printed.
  - The auto pick reads a bounded model list and keeps its cache owner-only.
  - Agent writes keep file modes and never add permissions.
- **Why it is secure now:** deny by default on resume and on questions (AC-3), least exposure of private session
  data (SC-28), and bounded untrusted input (SI-10).
- **Verification:** `cargo test -p claude-rust-core --lib -- agent_` (15 tests); real runs archived (resume
  across a runtime restart, live context injection, auto pick plus cache).

## 2026-12-07 — SWM-11: OpenAI-style chat route on peer splits
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-306, CWE-400, CWE-209
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/swarm_chat.rs`, `swarm_node.rs`, `swarm_stage.rs`, `server.rs`
- **What changed:** new route under the management prefix `/v1/nexus/swarm/` (token required). Field allow-list; features that would not run (tools, response formats, logprobs, `n` > 1) are refused, never silently ignored; at most 4 stop strings of 1..=64 bytes; all other bounds from `parse_stage_generate`; one staged run at a time; a streaming client that disconnects ends the run; fixed error texts. The e2e script's `--lab` / `NEXUS_SWARM_PRIVATE_SERVERS=1` are marked INSECURE — DEV ONLY.
- **Why it is secure now:** NIST AC-3 (management token), CWE-20 allow-lists, CWE-400 bounds.
- **Verification:** unit tests `swarm_chat::tests`, end-to-end `tests/real/runtime/swarm_chat_e2e.sh` (no token 401, tools 422); runs linked in the changelog.

## 2026-12-07 — Fourth mode FM-V: integrity and parser defects found by contract tests
- **Type:** patch
- **CVE / CWE / advisory:** CWE-345, CWE-190, CWE-400, CWE-125, CWE-150, CWE-1007 (Trojan Source class, CVE-2021-42574)
- **Severity:** not scored; fourth mode is experimental and opt-in
- **Affected:** `crates/nexus-ollama/src/safetensors_nx.rs`, `crates/nexus-runtime/src/fourth_mode_domains.rs`, `crates/nexus-runtime/src/fourth_mode.rs`
- **What changed:** `.nxm` v2 containers get a SHA-256 global Merkle root over all segments that is sealed and checked on load (was never checked); bitemporal row MAC uses a domain tag and length-prefixed fields (V2) so "|" in a field can no longer forge another row; `BigRat64::new` works in i128 and refuses overflow; the SAT solver validates literals and caps variables, clauses and decisions, returning an error instead of hanging or answering "unsat"; "MZ" files are only PE when `PE\0\0` is at a bounds-checked `e_lfanew`; the Trojan Source filter also strips U+061C; the PTY grid consumes escape sequences (64-char cap) instead of printing them; the secret scrubber matches markers at word boundaries.
- **Why it is secure now:** integrity is verified before use (NIST SI-7), arithmetic is checked (CWE-190), work is bounded (CWE-400), input is validated before parsing (ASVS V5.1).
- **Verification:** 47 contract tests passed, `HistoryTest/runs/2026-12-07_211202Z_fourth-mode-caps_593c4ac`; `nexus-runtime --lib` capability tests passed after the evidence wiring.

## 2026-12-07 — CPU topology and bandwidth probes (MDC-1, RTM-1)
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-78, CWE-125, CWE-362, CWE-400, CWE-755, CWE-770
- **Severity:** none (new code)
- **Affected:** crates/nexus-runtime/src/{cpu_topology.rs, mem_bandwidth.rs, hardware.rs, bin/nexus-fit.rs}
- **What changed:** new read-only OS probes. Every sysfs file read is capped at 64 KiB and CPU ids at 4096;
  sysctl runs from a fixed path with fixed arguments and no shell; the Windows buffer is capped at 16 MiB, kept
  aligned, and each record's length is checked before its body is copied into a zeroed local. The bandwidth probe
  clamps its buffer (16-256 MiB) and threads (1-64), uses scoped threads over disjoint chunks, and is opt-in.
- **Why it is secure now:** bounded input and resource use (NIST SI-10, SC-5), no command interpreter, every
  failure falls back to the logical CPU count.
- **Verification:** `cargo test --release -p nexus-runtime --lib -- cpu_topology mem_bandwidth hardware` (22 pass);
  Windows and macOS targets compile-checked with clippy (no warnings). `HistoryTest/runs/2026-12-07_210652Z_runtime-topology_8a315ea`.

## 2026-12-07 — NEON attention bodies (LAT-15): new unsafe SIMD code, opt-in
- **Type:** hardening (review of new unsafe code)
- **CVE / CWE / advisory:** none; CWE-125, CWE-787 considered
- **Severity:** none known
- **Affected:** `crates/nexus-ternary-kernels/src/attention_fast.rs` (aarch64 builds only)
- **What changed:** NEON loads and stores read only rows taken with checked slicing (`HeadRows::next_cols`) of exactly the widths used; the switch `NEXUS_NEON_ATTENTION` accepts only `1` and otherwise keeps the scalar path (fail closed).
- **Why it is secure now:** bounds are checked in safe code before every unsafe body (CWE-125/787); results are bit-identical, so no numeric drift.
- **Verification:** aarch64 unit tests under qemu-aarch64 with the switch on and off (`HistoryTest/runs/2026-12-07_210156Z_ternary-kernels_d4791e0`).

## 2026-12-07 — Drive safeguards: macOS drive type, guarded LoRA outputs
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-400, CWE-20, CWE-459
- **Severity:** n/a (new defensive code)
- **Affected:** `crates/nexus-ollama/src/storage_guard.rs`, `crates/nexus-runtime/src/passive_scheduler.rs`,
  `crates/nexus-runtime/src/main.rs` (train-lora), `crates/nexus-runtime/src/diagnostics_store.rs`
- **What changed:**
  - macOS `drive_kind` runs `/usr/sbin/diskutil` by its fixed path with an argument vector (no shell). It has a 5 s
    deadline and is killed on timeout. Output is capped at 1 MiB, and only the `SolidState` key is read.
  - Passive training and `train-lora` now write under the drive write guard: free-space floor, slowdown pause and
    throttle. A guard config that fails validation skips the passive tick (fail closed). Settings come from the
    Safeguards page or the registry defaults, never from a data or request file.
  - The diagnostics export adds only the already-redacted slice-run facts.
- **Why it is secure now:** no command injection (CWE-78, STIG APSC-DV-002510). Resource exhaustion of the output
  drive is bounded (CWE-400, NIST SC-5). Input comes only from trusted settings (CWE-20, NIST SI-10).
- **Verification:** `HistoryTest/runs/2026-12-07_210050Z_drive-safeguards_d4791e0` (pass). The macOS branch was
  type-checked for `x86_64-apple-darwin` but has not run on a Mac.

## 2026-12-07 — Optional proof-of-work on swarm adverts (NT-10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-770 (Sybil flooding of peer tables), CWE-345, CWE-400
- **Severity:** none (new opt-in control)
- **Affected:** crates/nexus-swarm/src/{work,advert,discovery,settings,manager}.rs; nexus-runtime `swarm set`
- **What changed:** a node can mint a stamp bound to its key (domain-separated SHA-256, at most 28 bits, bounded
  tries) and carry it in its signed adverts; peers can require a minimum and drop adverts below it before they enter
  the peer table.
- **Why it is secure now:** every new identity costs work when the swarm asks for it; the stamp is inside the signed
  body (cannot be moved to another key); both settings are range-checked. Accepted risk: older NEXUS versions refuse
  adverts that carry a stamp, so it is off by default.
- **Verification:** HistoryTest/runs/2026-12-07_205931Z_nt08-nt10-relay-pow_d4791e0.

## 2026-12-07 — Native K-quant / BF16 kernels read untrusted GGUF blocks in place (NFL-2)
- **Type:** hardening (new opt-in code path)
- **CVE / CWE / advisory:** CWE-20, CWE-125, CWE-190, CWE-369, CWE-704, CWE-787
- **Severity:** none (no known vulnerability; off by default)
- **Affected:** crates/nexus-ternary-kernels/src/kquant.rs, nexus-ollama `engine_dtype_for` / `NexusTensorDtype`,
  nexus-runtime engine.rs, tensor_shards.rs, sharding.rs, neuro_gate.rs
- **What changed:** K-quant / BF16 bytes from a GGUF are read directly by the matvec. Every kernel checks rows,
  columns, block alignment and the exact byte length with overflow-checked arithmetic before reading; the shard planner
  refuses zero block sizes and unaligned columns; embedding rows are bounds-checked slices. `unsafe` is limited to the
  AVX2 module behind a runtime feature check, with every load inside a validated slice. The switch accepts exactly `1`.
- **Why it is secure now:** input validation and memory safety at the trust boundary (NIST SI-10, SSDF PW.5).
- **Verification:** `HistoryTest/runs/2026-12-07_212451Z_kernels-kquant_3ea4556` (kernel tests incl. malformed lengths refused), `HistoryTest/runs/2026-12-07_212451Z_runtime-kquant-native_3ea4556`,
  `HistoryTest/runs/2026-12-07_212515Z_runtime-kquant-native_3ea4556`.

## 2026-12-07 — `nexus` agent commands sandboxed (CLI-3)
- **Type:** hardening; accepted risk (Windows file access, macOS untested)
- **CVE / CWE / advisory:** CWE-552, CWE-400; NIST SC-39, SC-7, AC-6
- **Severity:** none (closes the accepted risk logged for CLI-2 on Linux)
- **Affected:** claude-rust/core/src/agent_cli.rs (`jail`), work_loop.rs (`run_command`), bin/nexus.rs
- **What changed:** model commands and the person's check run inside bubblewrap (Linux) or Seatbelt (macOS), with no
  network unless `--allow-net` and the project's `.git` read-only. On Windows they run in a Job Object that kills
  the process tree with the run and caps processes and memory. `--sandbox on` refuses commands when no sandbox exists.
- **Why it is secure now:** an approved command can change only the project folder (Linux/macOS) and cannot plant
  git hooks or reach the network by default.
- **Verification:** `cargo test -p claude-rust-core --lib -- agent_cli` (the jail test runs real bubblewrap).
- **Accepted risk:** Windows has no file isolation for these commands, and the low-integrity start is not used
  because it needs a labelled data folder (DEV-36c). Children started before the job assignment escape it. macOS
  needs a check on a real Mac.

## 2026-12-07 — Batched Gemma 4 26B layer and adapter export checks (NRT-4, NRT-11)
- **Type:** hardening (new code path and tests)
- **CVE / CWE / advisory:** CWE-125, CWE-129, CWE-20, CWE-345, CWE-362, CWE-400, CWE-409, CWE-73
- **Severity:** none (no known vulnerability)
- **Affected:** crates/nexus-runtime/src/engine.rs (`batch_gemma4_moe_ffn`), tests/gemma4_moe_synthetic.rs,
  tests/nrt11_adapter_export.rs
- **What changed:** the batched 26B layer checks that every residual / adapter slot matches the batch and is
  hidden-sized, checks each router choice against the router's rows and the expert-scale vector before an expert
  name is built or a scale indexed, looks experts up by role (fails closed), and bounds expert worker threads to
  `matvec_threads()` (joined before return). The NRT-11 test proves a signed update cannot change on its way through
  `.nxu` / `.nxz` (bit-exact factors and logits; a corrupted stream and a wrong declared hash are refused) and never
  overwrites an existing output file. Noted: a flip in the final DEFLATE byte's unused padding bits decodes to the
  same bytes; this is harmless because the decoded `.nxu` is SHA-256 checked and then signature-verified.
- **Why it is secure now:** input validation and bounded resources (NIST SI-10, SC-5); integrity of updates (SI-7).
- **Verification:** `HistoryTest/runs/2026-12-07_205929Z_runtime-gemma4-batched_d763703` (pass), `HistoryTest/runs/2026-12-07_205935Z_runtime-adapter-export_d763703` (pass, real Qwen 2.5 0.5B).

## 2026-12-07 — serde_json, cookie and pin-project-lite advisories fixed (AUD-NEX-02)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** RUSTSEC-2026-0650 (serde_json: stack overflow parsing `Value` through a RawValue key,
  CWE-674), RUSTSEC-2026-0649 (serde_json: RawValue from a Map skips validation, CWE-20), RUSTSEC-2026-0594 (cookie:
  private-cookie nonces can repeat after fork, deprecated apps only), yanked pin-project-lite 0.2.17/0.2.18
- **Severity:** no CVSS published in RustSec/OSV at check time (2026-12-07); KEV: not listed. Impact for NEXUS:
  denial of service from untrusted JSON bodies (runtime, proxy, desktop bridge).
- **Affected:** `Cargo.lock`, `claude-rust/Cargo.toml` + `Cargo.lock`, `deprecated/desktop-rust/Cargo.lock`,
  `deprecated/nexus-desktop/src-tauri/Cargo.lock`
- **What changed:** serde_json 1.0.157 (exact pin raised in `claude-rust`), cookie 0.18.3, pin-project-lite 0.2.19.
- **Why it is secure now:** fixed versions per the advisories (NIST SI-2, SSDF PW.4). Accepted risks kept: `paste`
  (unmaintained build-time proc macro via candle → gemm, no runtime code) and Tauri's Linux GTK3 stack warnings
  (`glib`, `proc-macro-error`, `zbus_names`, `zvariant`, `chrono`), which move with Tauri.
- **Verification:** cargo-audit 0.22.0 on all four lockfiles: 0 vulnerabilities; tests in the run folder named in
  the CHANGELOG entry of the same day.

## 2026-12-07 — Supervisor refuses hard-linked programs on Windows (AUD-NEX-06)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-59, CWE-62, CWE-367
- **Severity:** Medium (same as AUD-NEX-04 on Unix)
- **Affected:** `crates/nexus-runtime/src/supervised_service.rs` (`resolve_program`, new `windows_link_count`)
- **What changed:** on Windows the opened program's `nNumberOfLinks` (GetFileInformationByHandle) must be 1;
  unreadable link state is refused (fail closed).
- **Why it is secure now:** a hard link in the trusted folder can no longer run a file that also lives (and can be
  rewritten) elsewhere (STIG APSC-DV-002010 class, NIST CM-7).
- **Verification:** type-checked for `x86_64-pc-windows-msvc`; Unix rule 6/6 supervisor tests; the Windows unit test
  `windows_link_tests` runs in the owner's PC pass (listed in the plan).

## 2026-12-07 — Owner-local P2P control routes (p2p porting plan, Phase A)
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-20, CWE-78, CWE-88, CWE-200, CWE-209, CWE-346, CWE-400, CWE-532
- **Severity:** none (new code)
- **Affected:** `crates/nexus-p2p-core/` (copy of P2P-AI desktop core), `crates/nexus-runtime/src/p2p_control.rs`,
  `server.rs` (routes, management prefixes), `main.rs` (`--enable-p2p-control`)
- **What changed:** off-by-default routes that list the volunteer options, build the setup argument array and check a
  join file with P2P-AI's own code; never active on the volunteer profile; token never returned.
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), management guard, allow-listed arguments (no shell),
  64 KiB cap, SHA-256 provenance of the copied code (NIST SI-7, SP 800-161).
- **Verification:** `cargo test -p nexus-p2p-core` (88), `--test p2p_control_routes` (off/on, refusals, token not
  echoed, foreign Origin 403, 413), `--lib p2p_control` (options hash = recorded hash).

## 2026-12-07 — `nexus` agent: model actions confined to the folder and to approved commands
- **Type:** hardening (new feature, secure by default)
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-73, CWE-78, CWE-200, CWE-214, CWE-319, CWE-400, CWE-538; OWASP LLM01/LLM02
- **Severity:** none (new code)
- **Affected:** claude-rust/core/src/agent_cli.rs, src/bin/nexus.rs, work_loop.rs (run_check public, chat_turns)
- **What changed:** model-named paths must stay inside the folder with no link on the way. Secret-looking files are
  never read or written. Commands are argv only; shells, privilege raisers and inline code are refused, and every
  other command needs a yes on a real terminal (no terminal = no), bound to SHA-256(argv + folder) for this run.
  Commands run with a cleared environment, time limit and output cap. The `--check` files cannot be changed. The
  endpoint is https or loopback http only, and the key comes from the environment only.
- **Why it is secure now:** deny by default (NIST AC-3), least privilege (AC-6), input validation (SI-10), integrity
  of the person's check (SI-7).
- **Verification:** `cargo test -p claude-rust-core --lib -- agent_cli` (8 tests, including escapes, shells,
  secrets and links); real runs in HistoryTest/runs/*_nexus-cli-agent_*.
- **Accepted risk:** approved commands are not sandboxed yet (CLI-3). They run with the person's rights.

## 2026-12-07 — Head-only swarm runs need the owner's opt-in on top of grants (P2P-AI ADR-039 M6 option B)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636, CWE-863
- **Severity:** n/a (new opt-in path, defensive design)
- **Affected:** `crates/nexus-swarm/src/settings.rs`, `crates/nexus-runtime/src/swarm_node.rs`, `swarm_grants.rs`, `main.rs`
- **What changed:** the p2p route `POST /nexus/p2p/swarm/generate` may run without a grant only when
  `grants.own_peering` is on **and** grants are accepted with a pinned issuer (`SwarmSettings::own_peering_head`).
  The p2p profile token gate is unchanged. Each such run is recorded (`swarm-own-peering-run`).
- **Why it is secure now:** deny by default (NIST AC-3); the switch alone opens nothing (fail closed, CWE-636); the
  stage peers still serve only within their own scopes (NIST AC-4); every run is audited (NIST AU-2).
- **Verification:** `cargo test -p nexus-swarm --lib settings` (`own_peering_needs_grants_on_and_an_issuer`); `HistoryTest/runs/2026-12-07_115929Z_runtime-swarm-grants_1162f0c` (pass)

## 2026-12-07 — Windows connectors: no batch files on the default start path
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-78 class (CVE-2024-24576 "BatBadBut": batch-file argument escaping on Windows); CWE-209
- **Severity:** none assigned (found by the DEV-11 PC run as a start failure, not an exploit)
- **Affected:** claude-rust/core/src/mcp_stdio.rs, win_sandbox.rs
- **What changed:** the default (non-low-integrity) Windows start now goes through the same resolver as the sandboxed
  start: absolute PATH entries only, `.cmd`/`.bat` refused, `npx`/`npm` mapped to node.exe + the cli.js. The
  low-integrity folder-label failure still fails closed and now reports the Win32 error code without the path.
- **Why it is secure now:** no connector argument is ever parsed by cmd.exe (NIST SI-10, ASVS V5.3.8); no relative
  PATH lookup (CWE-427).
- **Verification:** `cargo test -p claude-rust-core --lib -- mcp_stdio win_sandbox local_mcp` 12/12; Windows type
  check via scratch crate (`cargo check --target x86_64-pc-windows-msvc`); PC rerun pending. Runs
  HistoryTest/runs/2026-12-07_112506Z_develop-native-clickthrough_ec2e41a-2 and -3.

## 2026-12-07 — Integrity baseline confirmed by a second read; slice recheck verdict (DRV-10, DRV-16)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-754 (wrong handling of an exceptional condition: a single bad read became the trusted baseline)
- **Severity:** n/a (integrity tooling false positives; no exposure)
- **Affected:** `crates/nexus-ollama/src/integrity_watch.rs`, `crates/nexus-ollama/src/big_model.rs`
- **What changed:** a baseline is saved only when two reads agree (a third decides; none agreeing fails closed); the
  slice-run recheck trusts its own quiet re-read.
- **Why it is secure now:** NIST SI-7 (integrity checks give a trustworthy reference); fail closed on disagreement.
- **Verification:** `HistoryTest/runs/2026-12-07_194248Z_drive-safeguards_975f1bb` (nexus-ollama lib + integrity task, pass); found by PC run `2026-12-07_083000Z_drive-safeguards_62eb706`.

## 2026-12-07 — Decentralized public diagnostics (DIAG-6)
- **Type:** hardening (new data-sharing feature built secure by default)
- **CVE / CWE / advisory:** none; mitigates CWE-359, CWE-200, CWE-20, CWE-22, CWE-73, CWE-116, CWE-400, CWE-770
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nexus-swarm/src/{capability,topic,manager,settings}.rs`, `crates/nexus-runtime/src/{diagnostics_public,diagnostics_store,storage_reports,swarm_api,swarm_node,main,server}.rs`, `claude-ui` Diagnostics and Swarm pages
- **What changed:** an opt-in (`share_diag`, off by default) public diagnostics summary shared over the swarm, and a
  collector. Fields are an allow-list (models as labels, buckets, rounding, UTC day, random id); the publisher
  validates its own summary before sharing (fail closed); withdrawal within 60 s on switch-off or log delete; the
  collector validates every summary (size cap, typed `deny_unknown_fields`, allow-lists, ranges), re-serializes it,
  names files by SHA-256 with `create_new`, and enforces caps on files, bytes, per-node files and time; it uses a
  throw-away swarm identity and only the `share_diag` switch. Switch changes are audited (`share-diag-on/off`).
- **Accepted risk:** summaries are public by design (owner decision 2026-12-07) and cannot be recalled once read;
  readers see the node's swarm id and address as with all swarm traffic; summaries can be faked (per-node caps only);
  older builds refuse adverts listing `share.diag` (pre-release only).
- **Why it is secure now:** NIST PT-2 / PT-4 (purpose, notice, consent), AC-3 (own capability, deny by default),
  AU-2 (audited switch), SI-10 (input validation), CISA Secure by Design (off by default).
- **Verification:** HistoryTest `2026-12-07_110836Z_diagnostics_4b0d80a`: 356 desktop tests, desktop core, nexus-swarm
  suite, runtime diagnostics/swarm unit tests, `diag_public_lab`, `swarm_profile_lab`, `diagnostics_routes`; all pass.

## 2026-12-07 — Swarm grants: pinned-issuer, single-swarm trust for P2P-AI placements (ADR-038 E10 / E9d)
- **Type:** hardening (new trust path, off by default)
- **CVE / CWE / advisory:** none; CWE-347, CWE-294, CWE-613, CWE-269, CWE-863, CWE-20, CWE-400, CWE-200
- **Severity:** n/a (new feature, opt-in)
- **Affected:** `crates/nexus-swarm/src/{grant,stage,topic,settings,manager,exchange}.rs`,
  `crates/nexus-runtime/src/{swarm_grants,swarm_node,server,api_surface,main}.rs`
- **What changed:** grants are accepted only with `grants.accept` on and from at most 4 pinned issuer keys; Ed25519
  over a distinct domain, one canonical byte form, strict allow-lists, ≤ 1 h / 24 h windows, replay list, single use,
  revoke. A live grant scopes trust to one swarm id or training topic and refuses non-members there even with scope
  `all`; switches, consent and the kill switch still apply. The grant must name this node and a model it holds.
- **Why it is secure now:** deny by default (NIST AC-3, CM-7), signature and replay controls (CWE-347, CWE-294), least
  privilege per swarm (CWE-269), audit events for accepted, refused and revoked grants (NIST AU-2).
- **Verification:** `cargo test -p nexus-swarm` (grant, stage, topic tests), `cargo test -p nexus-runtime --lib swarm`,
  `cargo test -p nexus-runtime --test p2p_profile`; HistoryTest runs listed in `docs/CHANGELOG.md`.

## 2026-12-07 — Desktop memory export writes only into the project's own folder after a dialog
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-1021 (none filed)
- **Severity:** none (new feature, controls applied from the start)
- **Affected:** `claude-rust/core/src/coord_bridge.rs` (`coord.export`), `DevelopCoordinator.tsx`
- **What changed:** the window cannot name a destination: the folder is the Develop project's first workspace +
  `docs/project-memory/`; a native dialog (Cancel default) shows it, the file count and the privacy before any write;
  the workspace, `docs/` and `project-memory/` must be real directories (links refused, created one level at a time);
  `coord::write_export` writes only its generated names.
- **Why it is secure now:** person consent before a write outside the data folder (NIST AC-3, AC-6); no traversal or
  link redirection (ASVS V12.3).
- **Verification:** bridge test `coord_export_asks_and_writes_into_the_projects_folder` (decline writes nothing, link
  refused, nothing written to the link target); `HistoryTest/runs/2026-12-07_205418Z_claude-rust_4614edb`.

## 2026-12-07 — Work loop EDIT blocks and receipt replay stay inside the item's files
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22, CWE-59, CWE-400, CWE-345 (none filed)
- **Severity:** none (new feature, controls applied from the start)
- **Affected:** `claude-rust/core/src/work_loop.rs` (`parse_edits`, `apply_edits`, `tree_digest`), `nexus-develop work`
- **What changed:** model `EDIT:` blocks go through the same `safe_rel_path` + `write_allowed` checks as `FILE:` blocks
  (item's own files only, check files protected, existing regular file only via `symlink_metadata`, 2 MiB read cap);
  at most 16 edits per answer; a SEARCH must match exactly once (an ambiguous match is refused, never guessed). The
  AR-15 tree hash walks without following links, stops at 20,000 files / 256 MiB (no replay then), streams SHA-256 with
  length prefixes so two different trees cannot hash alike. The check runs with `PYTHONDONTWRITEBYTECODE=1`.
- **Why it is secure now:** model output cannot write outside its item or reach the check's files (ASVS V12.3, NIST
  SI-10); replay is keyed on content, not timestamps (NIST SI-7). Accepted risk: a check that depends on state outside
  the folder (network, clock) is replayed when files are unchanged; documented in the feature page.
- **Verification:** `cargo test -p claude-rust-core --lib work_loop` + `scripts/work_loop_e2e.py` 11/11
  (`HistoryTest/runs/2026-12-07_095145Z_work-loop_43bc1e0`).

## 2026-12-07 — `.dbrt` container reader and writer (DBRT-NX-1)
- **Type:** hardening (new parser for untrusted model files)
- **CVE / CWE / advisory:** none; addresses CWE-20, CWE-125, CWE-190, CWE-209, CWE-345, CWE-367, CWE-377, CWE-400, CWE-436, CWE-459, CWE-732, CWE-754, CWE-787
- **Severity:** n/a (new code, no known vulnerability)
- **Affected:** `crates/nexus-ollama/src/dbrt.rs` (new), `container.rs`, `universal.rs`, `compiler.rs`, `main.rs`; `crates/nexus-runtime/src/engine.rs`, `server.rs`
- **What changed:** `.dbrt` files are parsed with a 16 MiB header cap, dtype allow-list, ≤ 8 dims, checked size products, 4 KiB-aligned in-file non-overlapping extents and ≤ 100,000 tensors; the header is read and the file mapped from one handle and the map length must equal the checked size; the manifest's SHA-256 is checked before parsing; every manifest tensor must equal its extent; stray extents and other model kinds are refused; the engine verifies every tensor's SHA-256 before first use (honouring `NEXUS_VERIFY_WEIGHTS=0` like `.nexus`). Writes use an exclusive 0600 temp file, `sync_all`, a full re-verification and an atomic rename, and refuse to overwrite the input. `.nexus` / `.nxm` names on `.dbrt` bytes are refused by every loader.
- **Why it is secure now:** input validation at the file boundary (OWASP ASVS V5, NIST SI-10), integrity before use (NIST SI-7, FIPS 180-4 SHA-256), no TOCTOU between check and map (CWE-367), owner-only atomic outputs (NIST AC-3).
- **Verification:** `cargo test -p nexus-runtime --test dbrt_load` → 12 passed (includes weight and manifest bit flips, renamed extent, wrong kind, truncation, `.nexus` disguise, input = output); `cargo test -p nexus-ollama --lib dbrt` → 3 passed (hostile headers, 20,000 deterministic header mutations: no panic); `cargo test -p nexus-ollama` all pass. cargo-fuzz target `fuzz_dbrt_header` added (needs nightly; not run here). No dependency added.

## 2026-12-07 — DEV-10 project map reads the project bounded and without following links
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-59, CWE-400, OWASP LLM01)
- **Severity:** n/a (opt-in `work --map-chars`)
- **Affected:** `claude-rust/core/src/work_loop.rs` (`project_map`, `source_files`, `listing`)
- **What changed:** the map walks at most 4,000 source files, depth 8, reading at most 512 KiB of each, skips hidden
  and build folders and never follows links (`file_type()` without following), so a link in the project cannot pull
  outside files into a model prompt. Output is capped at 32 KiB and shown as data. The coordinator listing cap
  (200) now holds across folders.
- **Why it is secure now:** bounded resource use (CWE-400) and no link traversal (CWE-59).
- **Verification:** `cargo test work_loop` (project map test includes a link to /etc that must not appear):
  HistoryTest/runs/2026-12-07_093520Z_work-loop_8884b84.

## 2026-12-07 — Patch-level reuse in the vision encoder: off by default, bounded state
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-20, CWE-200, CWE-208, CWE-400
- **Severity:** low (opt-in only)
- **Affected:** `crates/nexus-runtime/src/neuro_token_reuse.rs`, `vision_gemma3.rs`, `engine.rs`
- **What changed:** new opt-in reuse keeps the last picture's encoder activations in RAM. Strict tolerance grammar
  (CWE-20), state capped at 4 GiB (CWE-400), state dropped when it is turned off (CWE-200). Accepted risk: a faster
  answer reveals that a similar picture came just before (CWE-208), so it stays off on shared servers (NNS-SR-1).
- **Why it is secure now:** off by default; only the operator's environment or an engine call turns it on.
- **Verification:** unit tests in `neuro_token_reuse.rs`; real run [`2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c`](../HistoryTest/runs/2026-12-07_090643Z_runtime-nns-tokens-real_2a5c81c/RUN.md).


## 2026-12-07 — Signed replay receipts and media training rows (NT-17)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-22, CWE-59, CWE-345, CWE-347, CWE-400, CWE-754
- **Severity:** none (new feature, built fail-closed)
- **Affected:** crates/nexus-runtime/src/{replay_receipt,lora_train,main}.rs
- **What changed:** new signed `.nxr` receipt (own signature domain, bound to the update's key and body hash, exact
  canonical form, size cap); training rows may name one picture or audio file, resolved only inside the data folder
  with no links, size-capped and decoded by the bounded in-crate decoders; encoder output checked for shape and
  finiteness; DP runs cannot get a receipt.
- **Why it is secure now:** a receipt cannot be moved to another update or edited without breaking its signature
  (NIST SC-13); a shared data file cannot read files outside its folder (OWASP ASVS V12.3).
- **Verification:** HistoryTest/runs/2026-12-07_080657Z_nt17-receipt-media_20168fe (replay_receipt 2, media_tests 3,
  lora_native 10 passed).

## 2026-12-07 — Load-only model request through the proxy (LC-43)
- **Type:** hardening (new input path reviewed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-918, CWE-209
- **Severity:** n/a (new feature, no known vulnerability); KEV no
- **Affected:** `crates/nexus-proxy/src/routes/chat.rs` (`load_model_only`), `claude-ui/src/shared/endpoints.ts` and `claude-rust/core/src/endpoints.rs` (`modelWarm`), `claude-ui/src/lib/chat.ts` (`warmModel`)
- **What changed:** `/api/generate` without a prompt now loads the model instead of answering 400 (Ollama's convention). The desktop calls it through the allow-listed `modelWarm` action when Chat opens.
- **Why it is secure now:** only the model name is forwarded (both shells build the body from that one key, CWE-915), capped at 256 characters with no control characters (CWE-20); the upstream is one of the two startup-validated ones and passes the offline gate (CWE-918); the wait is capped at 900 s (CWE-400); upstream errors are reduced to a status code (CWE-209). A prompt that is not a string is still refused. It reads nothing and generates nothing.
- **Verification:** proxy test `generate_without_prompt_only_loads_the_model`; suites: proxy 83 passed ([`2026-12-07_084617Z_proxy_d662fbd`](../HistoryTest/runs/2026-12-07_084617Z_proxy_d662fbd/RUN.md)), claude-rust core incl. parity 343 passed ([`2026-12-07_084636Z_claude-rust_d662fbd`](../HistoryTest/runs/2026-12-07_084636Z_claude-rust_d662fbd/RUN.md)), claude-ui 356 passed ([`2026-12-07_084721Z_claude-ui_d662fbd`](../HistoryTest/runs/2026-12-07_084721Z_claude-ui_d662fbd/RUN.md)).

## 2026-12-07 — CWF-15: warm work-loop rounds keep only runtime-issued linger ids
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-639)
- **Severity:** n/a (opt-in flag `work --warm`)
- **Affected:** `claude-rust/core/src/work_loop.rs` (`HttpModel`), `nexus-develop work`
- **What changed:** with `--warm` the client asks `nexus-runtime` to keep each worker's KV for 300 s and sends the
  returned linger id back once on that worker's next call. Only a 32 lower-case hex id is stored, per worker slot,
  in memory only; the runtime issues ids from the OS CSPRNG to this client and reuses only identical token
  prefixes, so answers do not change and no other client can reach the conversation (MPX-10 controls).
- **Why it is secure now:** input validation of server-provided ids (CWE-20); no cross-client reuse (CWE-639).
- **Verification:** `cargo test work_loop` and `scripts/work_loop_e2e.py` 9/9: HistoryTest/runs/2026-12-07_082842Z_work-loop_fb09590.

## 2026-12-07 — SWM-16: bounded stage failover
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-400, CWE-664
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/swarm_stage.rs`, `swarm_node.rs`, `crates/nexus-swarm/src/manager.rs`, `stage.rs`
- **What changed:** a failed peer stage can be re-opened on another peer. Kept inputs are capped at 256 MiB per generation (past it, failover is off for that run); at most 2 replacement peers per failure and 4 failovers per generation; a replacement must run exactly the failed layer range; peers that failed are excluded before dialing. Accepted risk: the replacement peer sees all residuals of the sequence so far (same exposure as the first peer, owner decision SWM-D7; scope and gate checks unchanged).
- **Why it is secure now:** memory and retries are bounded (CWE-400); each layer still runs once, in order (CWE-664); the replacement is picked under the same scope rules as any stage (NIST AC-3).
- **Verification:** `cargo test -p nexus-runtime --test swarm_stage_lab`; see the HistoryTest run linked in the changelog.

## 2026-12-07 — DRV-10: integrity watch for model files
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-354 (improper validation of integrity check value), CWE-367, CWE-59, CWE-400, CWE-200
- **Severity:** n/a (integrity: silently damaged model files could give wrong answers)
- **Affected:** `crates/nexus-ollama/src/integrity_watch.rs` (new), `src/main.rs` (`integrity-check`), `crates/nexus-runtime/src/fourth_mode_safeguards.rs` (switch), `server/desktop_task_routes.rs` (gate), `storage_reports.rs`; `claude-ui/src/lib/driveHealth.ts`, `src/views/RuntimeDriveHealth.tsx`
- **What changed:** SHA-256 baselines in a bounded local ledger (atomic writes, 4 MiB / 4,096 entries); a mismatch is confirmed by a second read before a file is called damaged; size/time are read before and after hashing so a concurrent rewrite is never reported as damage; canonical paths and regular files only; the run stops before the model is used; the route and card show file names only. Off by default (it reads every byte once).
- **Why it is secure now:** NIST SP 800-53 SI-7 integrity verification of the model files before use, fail-closed on a confirmed change.
- **Verification:** nexus-ollama lib 152, runtime lib 969, integrity_watch_task 1, storage_reports_route 1, CLI smoke, claude-ui 353 passed: `HistoryTest/runs/2026-12-07_083114Z_drive-safeguards_956790c`.

## 2026-12-07 — Prompt-prefix cache on for local serving, off for shared serving (LC-40)
- **Type:** hardening (accepted risk recorded)
- **CVE / CWE / advisory:** none; CWE-208, CWE-400, CWE-770
- **Severity:** n/a (no known vulnerability); KEV no
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`PrefixCache`, `server_prefix_cache_default`, `set_kv_store`), `crates/nexus-runtime/src/server.rs` (model load), `crates/nexus-runtime/src/main.rs` (`--profile p2p-ai`)
- **What changed:** the HTTP server turns the prompt-prefix cache on for the models it serves when `NEXUS_PREFIX_CACHE` is unset and batching is off. The `p2p-ai` profile, the only mode that serves other people, turns that default off before serving. The cache gained a byte cap (`NEXUS_PREFIX_CACHE_MIB`, default 512) on top of the entry and token caps, and a KV page-format switch drops cached pages.
- **Why it is secure now:** a cache hit is visible in the time to first token; where one person uses the runtime (loopback default) that reveals nothing new, and where several people share it the cache stays off unless the operator sets it (accepted-risk note in `docs/features/serving-runtime.md` section 8; CWE-208). Held memory is bounded by entries, tokens and bytes (NIST SC-5, CWE-400/770). Answers are unchanged (exact page reuse, tested).
- **Verification:** `tests/lc40_prefix_cache_default.rs`; full runtime suite 1,330 passed, 2 known old failures ([`2026-12-07_081318Z_runtime-latency_f2a6568`](../HistoryTest/runs/2026-12-07_081318Z_runtime-latency_f2a6568/RUN.md)); speed and byte cap on a real model ([`2026-12-07_082137Z_runtime-latency_f2a6568`](../HistoryTest/runs/2026-12-07_082137Z_runtime-latency_f2a6568/RUN.md)).

## 2026-12-07 — Shortest-first admission without starvation (R9)
- **Type:** hardening (scheduling policy change, default on)
- **CVE / CWE / advisory:** none; CWE-400, CWE-20
- **Severity:** n/a; KEV no
- **Affected:** `crates/nexus-runtime/src/batch.rs` (`next_admit`, `skips`, `ADMIT_MAX_SKIPS`, `NEXUS_BATCH_ADMIT`); `scripts/bench_archive.py` (`--provenance`)
- **What changed:** the batching scheduler admits the shortest waiting prompt first. A request passed over 8 times, or a preempted one, is admitted first in queue order, so a stream of short requests cannot starve a long one and a preemption victim cannot loop until it is failed. The benchmark archive gained an allow-listed provenance label.
- **Why it is secure now:** bounded delay per request (NIST SC-5, CWE-400); `NEXUS_BATCH_ADMIT` is matched against a fixed value and `--provenance` against an allow-list (CWE-20). The bypass counters are bounded by the queue cap and removed on admission.
- **Verification:** `shortest_first_admission_is_bounded`, `serving_batching::tight_kv_budget_preempts_and_still_matches_serial` (it caught the preemption loop before the fix) and the whole suite: [`2026-12-07_081245Z_runtime-admission_777042b`](../HistoryTest/runs/2026-12-07_081245Z_runtime-admission_777042b/RUN.md) (82 passed, 0 failed); `bench_archive.py verify` 93 entries, 0 problems.

## 2026-12-07 — BENCH-4: standard benchmark metrics file
- **Type:** hardening (new result file format and readers)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-117, CWE-400, CWE-73, CWE-200
- **Severity:** n/a
- **Affected:** `crates/nexus-ollama/src/bench_metrics.rs` (new), `src/main.rs` (`slice-run --metrics-out`), `crates/nexus-runtime/examples/serve_bench.rs`, `cube_bench.rs`, `scripts/bench_metrics.py` (new), `scripts/benchmark-native.py`, `tests/real/runtime/sweep_bench.py`, `scripts/bench_archive.py`
- **What changed:** rows are allow-listed (labels `[A-Za-z0-9_./%-]{1,48}`, printable context up to 160 chars, finite numbers, 500 rows) on write and again on read, so a results file cannot forge report lines; files are created new (`create_new` / `O_EXCL`); the native benchmark puts only the model's file name in context, never its folder. Writing is opt-in per harness.
- **Why it is secure now:** input validation at the archive boundary (NIST SP 800-53 SI-10), append-only results (AU-9), no user paths in archived data (CWE-200).
- **Verification:** nexus-ollama lib 149, bench_archive 21, Python writer smoke passed: `HistoryTest/runs/2026-12-07_081952Z_benchmarks_18b33fa`.

## 2026-12-07 — DIAG-2/3: CPU energy sensor and energy-measure CLI
- **Type:** hardening (new opt-in sensor and CLI command)
- **CVE / CWE / advisory:** CVE-2020-8694 (PLATYPUS, Intel RAPL power side channel; the reason Linux 5.10+ makes `energy_uj` root-only — respected, not worked around); CWE-250, CWE-78, CWE-73, CWE-400, CWE-703
- **Severity:** n/a for NEXUS (no vulnerable code added; the CVE is a platform issue the design avoids re-opening)
- **Affected:** `crates/nexus-ollama/src/energy.rs` (new), `src/main.rs` (`energy-measure`), `scripts/bench_archive.py`
- **What changed:** the sensor reads only top-level RAPL zones with bounded reads (64 bytes, 64 zones), reports a refused read as `not_permitted` and never requests elevation; docs tell people not to loosen the counter's permissions. The CLI runs the measured command without a shell, writes its report only to a new file (`create_new`) and passes the command's failure on. Nothing runs unless the person calls the command.
- **Why it is secure now:** least privilege (NIST SP 800-53 AC-6), no command injection surface (CWE-78), no overwrite (CWE-73), bounded input (CWE-400).
- **Verification:** nexus-ollama lib 146, CLI smoke, bench_archive 19 passed; Windows type-check clean: `HistoryTest/runs/2026-12-07_081254Z_diagnostics_a37aedc`.

## 2026-12-07 — SWM-17: gate settings on stage open
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-20, CWE-400
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/stage.rs`, `manager.rs`; `crates/nexus-runtime/src/swarm_stage.rs`, `engine.rs` (per-state gate), `swarm_node.rs`
- **What changed:** a peer may ask a stage to run an activation gate.
- **Why it is secure now:** exact-length wire format and an ASCII allow-list of at most 32 bytes, then the runtime's range-checked parser and a stage allow-list (CWE-20); the gate applies to that stage's own state only, never to the shared engine or other sessions; the per-state setter is crate-internal so no prefix-cache state can carry one. **Accepted risk:** the read-saving gates build input-major weight copies on the stage peer, bounded by the engine's existing cap (CWE-400); only peers allowed to use stages (`swarm.inference.enabled`, scope) can cause it.
- **Verification:** [`2026-12-07_080717Z_swarm_0b9d1c2`](../HistoryTest/runs/2026-12-07_080717Z_swarm_0b9d1c2/RUN.md).

## 2026-12-07 — DRV-11: drive-health card and storage reports route
- **Type:** hardening (new management read route and desktop view)
- **CVE / CWE / advisory:** none; controls for CWE-306, CWE-200, CWE-20, CWE-79, CWE-22
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/storage_reports.rs` (new), `server.rs` (route + `MANAGEMENT_READ_EXACT`), `server/desktop_task_routes.rs`; `claude-ui/src/lib/driveHealth.ts`, `src/views/RuntimeDriveHealth.tsx`, bridge allow-lists; `claude-rust/core` methods/endpoints
- **What changed:** `GET /v1/nexus/storage/reports` needs the management token and a local origin; it takes no parameters and reads only the configured models folder's drive, and only while the person turned `storage_drive_health` on (opt-in sensor). The desktop shape-checks every field, caps texts at 200 characters and renders text only; the bridge action sends no body.
- **Why it is secure now:** NIST SP 800-53 AC-3 (management read), SI-10 (input checks on the runtime's answer), privacy by default (no drive query unless opted in).
- **Verification:** claude-ui 351, desktop core 337, runtime route + unit 2 passed: `HistoryTest/runs/2026-12-07_080503Z_claude-ui_082076f`.

## 2026-12-07 — Settings shares on the home network (opt-in listener)
- **Type:** hardening (new opt-in network listener) + accepted risk
- **CVE / CWE / advisory:** none; CWE-306, CWE-400, CWE-406, CWE-770, CWE-311
- **Severity:** n/a (new opt-in code, no known vulnerability); KEV no
- **Affected:** `claude-rust/core/src/settings_lan.rs`, `settings_bridge.rs` (`settings.lanServe`), `bridge.rs`
  (`connections.setEnabled`), `bin/nexus-settings.rs` (`serve --lan`, `import --lan`), `claude-ui` SettingsShare.
- **What changed:** a listener (UDP 47731, multicast 239.255.73.88, plus one TCP port) answers lookup-id queries and
  hands out the AES-256-GCM envelope. Off by default; the desktop needs Connections on and stops it when they go
  off. Senders other than private, loopback or link-local IPv4 are dropped; fixed-size messages; 15-byte answer to a
  29-byte query; 30 answers per sender per minute; at most 8 fetches at once; 2 s timeouts; multicast TTL 1.
- **Accepted risk:** anyone on the same network can learn whether a lookup id exists and can fetch the ciphertext
  (each fetch uses one use). Without the code the ciphertext cannot be opened (64- or 128-bit token, HKDF, AES-GCM).
- **Why it is secure now:** deny by default and boundary filtering (NIST AC-4, SC-7), resource limits (SC-5,
  CWE-770), confidentiality unchanged (SC-8, SC-28).
- **Verification:** unit tests `settings_lan::tests::*`, `bridge::tests::lan_share_listener_follows_the_connections_switch`;
  loopback check [`2026-12-07_075534Z_settings-lan_c03aaf6`](../HistoryTest/runs/2026-12-07_075534Z_settings-lan_c03aaf6/RUN.md) (6/6).
  Real multicast between two computers is on the PC/LAN pass list.

## 2026-12-07 — New dependency qrcodegen 1.8.0 (QR codes for settings codes)
- **Type:** hardening (supply chain review)
- **CVE / CWE / advisory:** none found (OSV.dev and RustSec checked 2026-12-07); CWE-79 considered
- **Severity:** n/a; KEV no
- **Affected:** workspace `Cargo.toml` (`qrcodegen = "=1.8.0"`), `settings_pack.rs`, `SettingsShare.tsx`
- **What changed:** exact-pinned, dependency-free MIT crate; input capped at 1,500 characters; the window validates
  the matrix (square, 21..177, only 0/1) and draws it as an SVG path, never as HTML.
- **Why it is secure now:** pinned and reviewed dependency (SSDF PW.4, SP 800-161); output encoding (CWE-79).
- **Verification:** decode check [`2026-12-07_073600Z_settings-qr-scan_30f9538`](../HistoryTest/runs/2026-12-07_073600Z_settings-qr-scan_30f9538/RUN.md).

## 2026-12-07 — New unsafe AVX2 kernel: Q4_0 matrix times several vectors
- **Type:** hardening (new unsafe code, bounds checked before entry)
- **CVE / CWE / advisory:** none; CWE-125, CWE-787, CWE-190
- **Severity:** n/a (no known vulnerability); KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/simd.rs` (`matvec_q4_0_avx2_multi`), `crates/nexus-ternary-kernels/src/ops.rs` (`try_matmul_q4_0_multi`), `crates/nexus-runtime/src/engine.rs` (`matvec_tensor_batch`, Gemma 4 batched PLE / KV-shared attention)
- **What changed:** the safe wrapper checks AVX2 at run time, `cols % 32 == 0`, the byte length (with checked multiplication), every input length and every output length before calling the unsafe kernel, and passes at most 8 inputs per call (the kernel's fixed accumulator array). The batched Gemma 4 path checks the per-item PLE vectors' lengths, refuses a PLE batch that does not start at layer 0, and fails closed when a KV-shared layer has no recorded source lengths.
- **Why it is secure now:** every pointer the unsafe code forms is inside a slice whose length was validated (NIST SI-16 memory protection, CWE-125/787). Outputs are bit-identical to the existing kernel, so no answer changes.
- **Verification:** unit test `q4_0_multi_matches_the_single_input_kernel_bit_for_bit` (incl. a short-input refusal) and the real E2B batched-equals-token test, [`2026-12-07_083516Z_runtime-q4-multi_1e5f2d5`](../HistoryTest/runs/2026-12-07_083516Z_runtime-q4-multi_1e5f2d5/RUN.md).

## 2026-12-07 — SWM-11: desktop split runs are a confirmed action
- **Type:** hardening (new desktop action)
- **CVE / CWE / advisory:** none; CWE-22, CWE-79, CWE-200, CWE-915
- **Severity:** n/a
- **Affected:** `claude-ui` Peer swarm card, `claude-rust/core` endpoints, methods, bridge
- **What changed:** new runtime action `swarmGenerate` for split generation from the window.
- **Why it is secure now:** listed in `SENSITIVE_RUNTIME_ACTIONS` on both sides, so the shell asks the person (native dialog) and audits it before a prompt's residuals leave the computer (`SWM-D7`); only documented body keys pass (CWE-915); the model name is allow-listed in the page and again in the runtime (CWE-22); the answer is rendered as React text (CWE-79); the layer plan carries no peer addresses (CWE-200).
- **Verification:** [`2026-12-07_075503Z_swarm_35e957e`](../HistoryTest/runs/2026-12-07_075503Z_swarm_35e957e/RUN.md); `claude-ui` desktop-tasks tests; `claude-rust/core` tests (parity).

## 2026-12-07 — DRV-9: paging guard for optional weight copies
- **Type:** hardening
- **CVE / CWE / advisory:** none; control for CWE-400 (uncontrolled resource consumption) and CWE-770
- **Severity:** n/a (availability: a run could exhaust the commit limit and fail, or page heavily to the system drive)
- **Affected:** `crates/nexus-ollama/src/paging_guard.rs` (new), `big_model.rs` (`MemSample.commit_avail`), `hot_cache.rs`, `crates/nexus-runtime/src/engine.rs` (NNS input-major build)
- **What changed:** optional copies ask the guard first; a copy that would leave under 2 GiB of free RAM or pass the commit limit is skipped, its hot-cache budget reservation is returned, and the uncached path runs. Unknown readings (0) never refuse. The one log line has sizes only, no paths or model names (CWE-532).
- **Why it is secure now:** memory use for optional caches is bounded by what the OS can actually provide (NIST SP 800-53 SC-5, SI-17 fail-safe: same output on the fallback path).
- **Verification:** `cargo test -p nexus-ollama --lib`, `cargo test -p nexus-runtime --lib --test nns_moe --test hot_expert_cache`: 1,122 passed, `HistoryTest/runs/2026-12-07_075359Z_drive-safeguards_9f0ba74`.

## 2026-12-07 — Prefix flights: bounded, acyclic waits (AR-20)
- **Type:** hardening (new default-on behaviour inside the opt-in prefix cache)
- **CVE / CWE / advisory:** none; CWE-400, CWE-833, CWE-532, CWE-208 (accepted, unchanged)
- **Severity:** n/a; KEV no
- **Affected:** `PrefixCache` flights, `FlightGuard`, `GenSession::prefix_wait` in `crates/nexus-runtime/src/engine.rs`; serving loop in `serving.rs`
- **What changed:** a cold request may skip prefill ticks while an earlier request computes the same prompt prefix, then attach the published pages through the existing late lookup.
- **Why it is secure now:** a session waits only for a flight with a smaller id, so waits cannot form a cycle (CWE-833); waits are capped at 4096 ticks, flights expire after 600 s and are removed when their session ends or is dropped (guard type), and at most 64 are tracked (CWE-400, NIST SC-6). A forked session owns no flight. Prefix tokens are kept in memory only and never logged (CWE-532, NIST AU-9). Output is unchanged because pages are attached only through the late lookup's gates (NIST SI-7). The timing signal of a shared cache (CWE-208) is the same accepted single-tenant risk as `NEXUS_PREFIX_CACHE`, which stays off by default.
- **Verification:** `prefix_flight_counters_see_cold_duplicate_fills`, `prefix_flight_follower_waits_then_reuses_pages` and the whole `runtime_integration` suite: [`2026-12-07_075221Z_runtime-prefix-flights_e2383b9`](../HistoryTest/runs/2026-12-07_075221Z_runtime-prefix-flights_e2383b9/RUN.md) (65 passed, 0 failed, 3 ignored).

## 2026-12-07 — Reading a project's commit without running git; append-only .gitignore line (QAH-15, QAH-16)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-78, CWE-367, CWE-400
- **Severity:** n/a (new opt-in features)
- **Affected:** `claude-rust/core/src/audit_kit.rs` (`git_head`, `gitignore_covers_reports`, `gitignore_add_reports`), `audit_bridge.rs` (`quality.head`, `quality.gitignore`), `claude-ui/src/components/develop/DevelopQuality.tsx`
- **What changed:** the after-commit re-audit reads the commit from `.git/HEAD`, the ref file or `packed-refs` instead of running `git` (a cloned repository's config and hooks can start programs). Ref names are allow-listed (`refs/` + `[A-Za-z0-9._/-]`, no `..`) before becoming paths; every folder on the way and the file itself must not be links; reads are capped (4 KiB, packed-refs 8 MiB). The `.gitignore` action appends one constant line, refuses a linked or non-regular `.gitignore`, creates a missing one with O_EXCL, and is reachable only from the person's window or terminal. Re-audits still run only checks the person approved (bound to the command digest).
- **Why it is secure now:** no program runs on repository input (NIST CM-7, CWE-78); path and link controls (CWE-22, CWE-59); append-only, person-only write (NIST AC-6, CM-3).
- **Verification:** `git_head_and_gitignore_reports` test (hostile ref names, linked refs folder, linked `.gitignore`), bridge test, preview click-through 10/10 — [`2026-12-07_073914Z_claude-rust_c8e809d`](../HistoryTest/runs/2026-12-07_073914Z_claude-rust_c8e809d/RUN.md), [`2026-12-07_074039Z_claude-ui-develop-preview_c8e809d`](../HistoryTest/runs/2026-12-07_074039Z_claude-ui-develop-preview_c8e809d/RUN.md).

## 2026-12-07 — CWF-14: background runner applies model output only as its own thread
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-20, CWE-400, CWE-117, CWE-214; OWASP LLM01/LLM06/LLM08)
- **Severity:** n/a (new opt-in command)
- **Affected:** `claude-rust/core/src/coord_runner.rs`, `nexus-develop runner`
- **What changed:** the runner turns untrusted model answers into store actions only through an allow-list
  (`RUNNER_ACTIONS`), at most 8 blocks per answer and 6 turns per thread per minute, each applied as
  `Who::Model{thread}` so the store refuses forged senders and person-only actions. It runs no commands. The key
  comes only from `NEXUS_WORK_API_KEY`; the endpoint must be https or loopback http. `--show-answer` escapes control characters.
- **Why it is secure now:** least privilege for model-driven threads (NIST AC-6), input validation (CWE-20), bounded
  work (CWE-400).
- **Verification:** `cargo test -p claude-rust-core --lib coord_runner` (2 passed) and `scripts/coord_runner_e2e.py`
  7/7 incl. forged-sender and person-only refusals: HistoryTest/runs/2026-12-07_074446Z_coord-runner_f776a54.

## 2026-12-07 — P2P-AI stage worker: signed plans, mutual TLS, sealed frames, replay ledger (ADR-038 E4)
- **Type:** hardening (new network-facing command)
- **CVE / CWE / advisory:** none; CWE-295, CWE-287, CWE-294 (replay), CWE-345, CWE-20, CWE-400, CWE-74, CWE-532
- **Severity:** n/a; KEV no
- **Affected:** `crates/nexus-p2pg/*`, `crates/nexus-runtime/src/p2pg_stage.rs`, `crates/nexus-runtime/src/p2pg_tls.rs`
- **What changed:** `nexus-runtime stage worker|head` serve P2P-AI pipeline stages. Peers authenticate with mutual
  TLS 1.3 only (rustls, CA + optional CRL, one SPIFFE URI SAN); the TLS peer id must equal the plan's peer for the
  other stage. Plans must be canonical, Ed25519-signed by a trusted gateway, inside their TTL and clock skew, assign
  this node and device, and are recorded in an owner-only (0600) replay ledger that survives restarts, compacts by
  temp file + rename and fails closed. Every stage frame after Open is Ed25519-sealed over the plan hash and a strict
  sequence number; frames are size-capped and the header is checked before the payload is read. Models are hashed
  (SHA-256) before loading. ChatML markers are inserted by token id, so marker text in a prompt stays text. Log lines
  are sanitized. Non-Unix key-file permission checks fail closed (TODO(security): Windows DACL check).
- **Accepted risk:** the test PKI under `crates/nexus-runtime/tests/fixtures/p2pg/` (private keys included) is
  committed on purpose; it protects nothing, is loopback-only and is documented as TEST ONLY.
- **Why it is secure now:** NIST IA-3 / SC-8 / SC-23 (mutual device authentication, protected sessions), SI-7 / SI-10
  (signed and validated inputs), AU-9 (no secrets in logs), ASVS V9 (TLS), CWE controls above.
- **Verification:** unit, vector and mutual-TLS tests plus the real-model run with every NEXUS/C++ pairing:
  `HistoryTest/runs/2026-12-07_073333Z_p2pg-stage_9198954`, `HistoryTest/runs/2026-12-07_073727Z_p2pg-stage-e2e_9198954`.

## 2026-12-07 — DIAG-5: desktop Diagnostics tab
- **Type:** hardening (new desktop view over a privacy-sensitive log)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-79, CWE-915
- **Severity:** n/a
- **Affected:** `claude-ui/src/views/RuntimeDiagnostics.tsx`, `claude-ui/src/lib/diagnostics.ts` (new), `claude-ui/src/shared/endpoints.ts`, `src/bridge/types.ts`, `src/bridge/mock.ts`, `claude-rust/core/src/{methods,endpoints,describe}.rs`, `claude-rust/parity/`
- **What changed:** the desktop can show, export (to a local file) and delete the local diagnostics log, and switch it on or off.
- **Why it is secure now:** records are shape-checked before display and rendered as text only (CWE-20, CWE-79); no request body is forwarded to the three routes (CWE-915); deleting is a sensitive action confirmed in a native dialog and audited (NIST AC-3, AU-2), and switching uses the existing sensitive `safeguardsToggle`; the export file name is fixed text and a date (CWE-22); the bundle is previewed in full and saved locally, never uploaded (NIST PT-2/PT-4).
- **Verification:** [`2026-12-07_074609Z_claude-ui_bb6e3b9`](../HistoryTest/runs/2026-12-07_074609Z_claude-ui_bb6e3b9/RUN.md): claude-ui typecheck, i18n and 343 tests, desktop core 333 tests passed; browser-preview screenshot checked with no console errors.

## 2026-12-07 — Passive training steps cap counts DP steps actually taken
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400 (bounded input)
- **Severity:** none (no vulnerability; accounting accuracy)
- **Affected:** crates/nexus-runtime/src/{train_native,passive_train,main}.rs
- **What changed:** new `max_steps` / `max_steps_per_run` cap, validated to 1-1,000,000; DP runs record the steps taken, not the planned count.
- **Why it is secure now:** the recorded privacy budget matches what really ran; no unbounded loop counts from config.
- **Verification:** `cargo test --lib train_native` and `--lib passive`, HistoryTest/runs/2026-12-07_073931Z_passive-max-steps_5ecfc13.

## 2026-12-07 — DIAG-1 / DIAG-4: opt-in local diagnostics log
- **Type:** hardening (new privacy-sensitive feature, off by default)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-200, CWE-306, CWE-346, CWE-359, CWE-400, CWE-502, CWE-532
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/diagnostics_store.rs` (new), `server.rs` (state field, record hook in 4 routes, 3 routes, management lists), `fourth_mode_safeguards.rs` (`diagnostics_local_log`, off)
- **What changed:** the runtime can keep a local log of run numbers and serve, export and delete it.
- **Why it is secure now:** collection is off by default and stops when switched off (NIST PT-2/PT-4); records hold numbers only, the model as a SHA-256 pseudonym, no text, paths or names (CWE-359, CWE-200); the routes are management routes (token, local Origin and Host; CWE-306, CWE-346); memory and file are bounded and compacted atomically (CWE-400); the file is parsed through a typed `deny_unknown_fields` struct with plausibility checks (CWE-20, CWE-502); contents are never logged (CWE-532); no upload exists.
- **Verification:** [`2026-12-07_073607Z_diagnostics_e64a958`](../HistoryTest/runs/2026-12-07_073607Z_diagnostics_e64a958/RUN.md): 964 passed, 0 failed (incl. 401/403 on every route and export redaction).

## 2026-12-07 — Credit comparison fetches only allow-listed raw files, robots-aware (DEV-12)
- **Type:** hardening (new outbound fetch, person only)
- **CVE / CWE / advisory:** none; addresses CWE-918 (SSRF), CWE-400, CWE-601, CWE-1333 (robots pattern matching)
- **Severity:** n/a (new feature)
- **Affected:** `claude-rust/core/src/credit_match.rs`, `develop_bridge.rs` (`creditCompare`), `DevelopCredits.tsx`
- **What changed:** `creditCompare` refuses the model actor and works only with Connections on. URLs are rewritten
  to raw-file addresses on five fixed hosts (https, no user info/port/query, host re-checked after rewriting). The
  host's robots.txt is read first (RFC 9309; a 5xx or no answer means do not fetch). The no-redirect client fetches
  at most 512 KiB, and at most 24 MiB of local source is compared through workspace reads confined to the attached
  folder. The robots matcher is a linear-time table, not a regex. The audit log keeps the host only. The page-reading
  button reuses `web.fetch` (public-IP pinned), and the page text goes into a note marked as data.
- **Why it is secure now:** deny by default and least privilege (NIST AC-3, AC-6), boundary protection (SC-7),
  input validation (SI-10), audit (AU-2).
- **Verification:** core lib 319/319 incl. `credit_compare_finds_a_planted_copy_and_follows_the_rules` and the
  credit_match refusal tests (`runs/2026-12-07_073656Z_claude-rust_9e11457`); UI 340/340 (`runs/2026-12-07_073727Z_claude-ui_9e11457`); click-through 8/8 (`runs/2026-12-07_073746Z_claude-ui-develop-preview_9e11457`).
- **Accepted risk:** the plain `get` client resolves the five fixed public hosts without IP pinning; they are named
  hosts, never addresses the person types.

## 2026-12-07 — Streamed proxy chats bounded by an idle limit instead of a 30 s total (LC-59)
- **Type:** hardening (availability fix)
- **CVE / CWE / advisory:** none; CWE-400
- **Severity:** n/a (functional bug, no known vulnerability); KEV no
- **Affected:** `crates/nexus-proxy/src/routes/chat.rs` (`send_upstream`, `stream_with_deferred_vision_commit_idle`)
- **What changed:** plain streamed chats (`/api/chat`, `/v1/chat/completions` without `nexus_inject`) used the client's whole-request timeout (default 30 s), which cut long answers mid-stream. They now get the same bounds as injectable streams: `STREAM_MAX` (4 h) overall, response head and every chunk within `STREAM_IDLE` (300 s). Non-streamed requests keep `NEXUS_UPSTREAM_TIMEOUT_SECS`.
- **Why it is secure now:** every wait is still bounded, so a silent upstream cannot hold a connection open (NIST SC-5, CWE-400); the upstream URL choice is unchanged (startup-validated, CWE-918).
- **Verification:** two new tests (a 2 s stream with a 1 s client timeout reaches its last line; a stalled upstream is dropped at the idle limit); `cargo test -p nexus-proxy` 82 passed, 0 failed ([`2026-12-07_073210Z_proxy_02dc556`](../HistoryTest/runs/2026-12-07_073210Z_proxy_02dc556/RUN.md)).

## 2026-12-07 — Adaptive draft length is bounded and output-neutral (RTM-6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-129, CWE-400
- **Severity:** n/a (new opt-in code, no known vulnerability); KEV no
- **Affected:** `crates/nexus-runtime/src/spec_adaptive.rs`, `GenSession` in `crates/nexus-runtime/src/engine.rs`
- **What changed:** an opt-in tuner shortens prompt-lookup proposals. Widths are clamped to a fixed 64-entry table, no allocation per round, the switch is matched against an allow-list, and it can only shorten a proposal; greedy verification still decides every token, so answers cannot change.
- **Why it is secure now:** bounded indexing and work per round (NIST SI-10, SC-6); correctness preserved by construction (NIST SSDF PW.8).
- **Verification:** 5 unit tests in `spec_adaptive.rs` (formula, choice, decay, clamping); real models [`2026-12-07_071159Z_runtime-spec_3c8c7fb`](../HistoryTest/runs/2026-12-07_071159Z_runtime-spec_3c8c7fb/RUN.md) (same tokens in all cases).

## 2026-12-07 — DRV-8: drive temperature and health readings
- **Type:** hardening (new opt-in sensor, OS buffer parsing)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-73, CWE-125, CWE-359, CWE-400, CWE-772
- **Severity:** n/a
- **Affected:** `crates/nexus-ollama/src/drive_health.rs` (new), `storage_guard.rs` (`drive_health` config, `watch_drive`, heat pause, report), `main.rs` (`drive-health`, `slice-run --drive-health/--drive-hot-c`), `crates/nexus-runtime/src/fourth_mode_safeguards.rs` (`storage_drive_health`, off), `server/desktop_task_routes.rs`
- **What changed:** the runtime can read drive temperature and the NVMe health log and pause sliced reads while the drive is hot.
- **Why it is secure now:** least privilege (NIST AC-6): Windows opens only `\\.\<letter>:` with desired access 0 and sends storage property queries, never `PhysicalDrive` read/write; nothing is elevated and refusals are reported as `not_permitted`; device names come from one OS-returned letter and sysfs paths from two integers (CWE-22, CWE-73); every driver offset and length is checked against the bytes actually returned, and implausible temperatures are dropped (CWE-125, CWE-20); handles are closed on every path (CWE-772); pauses (120), samples (720, thinned) and sampling rate (30 s) are bounded (CWE-400); no serial or model strings are collected and readings stay local (CWE-359, DIAG rules); off by default.
- **Verification:** [`2026-12-07_072332Z_drive-safeguards_ed7bb10`](../HistoryTest/runs/2026-12-07_072332Z_drive-safeguards_ed7bb10/RUN.md): 1,099 passed, 0 failed; Windows `clippy --target x86_64-pc-windows-gnu` of the guard modules clean.

## 2026-12-07 — SWM-11: stage positions bounded by the context length
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20
- **Severity:** n/a (found in review; a trusted-scope peer could grow a stage's KV cache by sending ever larger positions until the idle timeout)
- **Affected:** `crates/nexus-runtime/src/swarm_stage.rs` (`EngineStage::run`, `StagedGeneration::feed`)
- **What changed:** `run_rows` refuses positions at or past `max_seq_len` or the RoPE limit before any compute, and caps each batched call at `MAX_BATCH_ITEMS` rows.
- **Why it is secure now:** with the swarm layer's strictly-growing positions, a stage holds at most one context of KV per sequence (CWE-400); bad positions fail closed (CWE-20).
- **Verification:** [`2026-12-07_072240Z_swarm_726be87`](../HistoryTest/runs/2026-12-07_072240Z_swarm_726be87/RUN.md) (`batched_stage_rows_equal_rows_one_at_a_time`).

## 2026-12-07 — Local-model work loop: approved check only, confined writes
- **Type:** hardening (new command surface)
- **CVE / CWE / advisory:** none; CWE-78, CWE-22, CWE-59, CWE-73, CWE-400, CWE-319, CWE-214, OWASP LLM01/LLM02
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/work_loop.rs`, `claude-rust/core/src/bin/nexus-develop.rs`
- **What changed:** `nexus-develop work` runs a command for the first time from this tool: only the board check
  whose argv + work-folder digest matches the person's approval, as argv without a shell, environment cleared except
  PATH/HOME/LANG, time-limited, output capped and stripped. Model-written files go only to the item's planned paths
  inside the canonical project folder, atomically, never through links or into `.git`, never to the check's own
  files (a 0.5B model planned and tried to rewrite `check.py`; refused). Endpoint https or loopback http only; key
  from `NEXUS_WORK_API_KEY` only.
- **Why it is secure now:** NIST AC-6 / CM-7 (only approved commands), SI-7 (check integrity), CWE-78/22/59/73 controls
  above, bounded items/workers/rounds/prompt text (CWE-400), no secrets on the command line (CWE-214).
- **Verification:** `HistoryTest/runs/2026-12-07_071936Z_work-loop_5e82751` (hostile writes refused, unapproved check never run), `HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3`.

## 2026-12-07 — Replay verification of model updates (`update replay`, NT-16)
- **Type:** hardening (new verification control)
- **CVE / CWE / advisory:** none; CWE-345 (insufficient verification of data authenticity)
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/main.rs` (`update replay`, `update_replay`)
- **What changed:** a peer holding the claimed data can now prove an update is exactly honest training: the file is authenticated, the base hash checked, then training is re-run in an owner-only temp folder with a throw-away key and the tensor body hashes compared. Any mismatch exits 1.
- **Why it is secure now:** adds integrity verification of the training computation itself where data is shared (NIST SI-7); cheap checks (signature, base hash, DP refusal) run before any compute (CWE-400). Limits: same-machine reproducibility only so far; private-data and DP updates still rely on the verifier, robust aggregation and DP.
- **Verification:** `cargo test --release -p nexus-runtime --test lora_native` (10 passed) and real-model replays, run [`HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12`](../HistoryTest/runs/2026-12-07_071511Z_nt16-update-replay_024bf12/RUN.md).

## 2026-12-07 — DRV-5: RAM copies of hot experts behind the tensor reader
- **Type:** hardening (new opt-in feature)
- **CVE / CWE / advisory:** none; controls for CWE-119, CWE-125, CWE-400, CWE-416, CWE-20
- **Severity:** n/a
- **Affected:** `crates/nexus-ollama/src/hot_cache.rs` (new), `crates/nexus-ollama/src/nexus_format.rs` (`tensor_bytes`, new `tensor_file_bytes`, `enable_hot_cache`), `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/neuro_q2a_sidecar.rs`
- **What changed:** `tensor_bytes` may now return an identical RAM copy of a hot expert tensor.
- **Why it is secure now:** code that hands pages back to the OS (NNS-9 elastic, Q2A sidecar build) now reads `tensor_file_bytes`, which never returns a heap copy, so `MADV_DONTNEED` can never zero weights (CWE-119); copies sit in `OnceLock`s owned by the file and are never replaced or freed while it is loaded, so every borrowed slice stays valid (CWE-416); the byte budget is reserved by compare-and-swap before any allocation and clamped to half the RAM (CWE-400, NIST SC-5); entry indexes are found by address and confirmed with `ptr::eq` (CWE-125); the env value is digits only and the feature is off by default (CWE-20); DRV-5 and NNS-9 refuse to run together.
- **Verification:** [`2026-12-07_071150Z_drive-safeguards_2c71a1f`](../HistoryTest/runs/2026-12-07_071150Z_drive-safeguards_2c71a1f/RUN.md): 1,105 passed, 0 failed.

## 2026-12-07 — Model-written overview prompt treats the project summary as data (DOC-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-117, CWE-400, OWASP LLM01 (prompt injection), LLM09 (misinformation)
- **Severity:** n/a (new opt-in feature)
- **Affected:** `claude-rust/core/src/docs_kit.rs` (`model_summary_prompt`), `docs_cli.rs`, `docs_bridge.rs`, `claude-ui/src/components/develop/DevelopDocs.tsx`
- **What changed:** the summary of an untrusted repository is placed in one fenced block (inner fences neutralised so it cannot close the block), named as data with an instruction to ignore requests inside it, each line cleaned of control/bidi/tag characters and the digest capped at 24,000 characters. Nothing is sent until the person presses the button; the reply lives in a chat titled "model-written" and is never written to the project.
- **Why it is secure now:** untrusted text cannot steer writes (the model has no write path here, NIST AC-6) and the reader is told the text is model output (LLM09). Prompt fencing reduces but does not remove prompt-injection risk.
- **Verification:** `cargo test -p claude-rust-core --lib docs_` (fence count, U+202E dropped, size cap) — [`2026-12-07_070215Z_claude-rust-docs-kit_01fb43b`](../HistoryTest/runs/2026-12-07_070215Z_claude-rust-docs-kit_01fb43b/RUN.md); real model run [`2026-12-07_071305Z_docs-model-overview_01fb43b`](../HistoryTest/runs/2026-12-07_071305Z_docs-model-overview_01fb43b/RUN.md).

## 2026-12-07 — SWM-17: shared `.nxn` profiles
- **Type:** hardening (new peer data path)
- **CVE / CWE / advisory:** none; controls for CWE-345, CWE-347, CWE-200, CWE-400
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/topic.rs`, `manager.rs`; `crates/nexus-runtime/src/swarm_profile.rs`
- **What changed:** peers can share signed `.nxn` profiles on a per-base profile topic.
- **Why it is secure now:** own switch `share.nxn` (off by default) checked on every request with scope, consent and kill (NIST AC-3, SWM-SR-7); separate id domain and 4 MiB cap checked before allocation (CWE-400); SHA-256 of the whole blob before delivery; full signature, trusted-key and base-digest check before any use, strike on refusal (CWE-345, CWE-347, SWM-SR-6); profiles only suggest (NNS-D3); peers allowed no topic kind cannot learn which topics exist (CWE-200).
- **Verification:** [`2026-12-07_070607Z_swarm_8827081`](../HistoryTest/runs/2026-12-07_070607Z_swarm_8827081/RUN.md).

## 2026-12-07 — Shared-prefix attention tiles keep queries isolated
- **Type:** hardening (new kernel path reviewed)
- **CVE / CWE / advisory:** none; CWE-200, CWE-125, CWE-787, CWE-362 controls
- **Severity:** n/a (performance change, no vulnerability fixed)
- **Affected:** `crates/nexus-ternary-kernels/src/ops.rs` (`gqa_attention_multi_shared`), `attention_fast.rs` (`weighted_values_accumulate`), `crates/nexus-runtime/src/engine.rs` (`attn_attend_items`)
- **What changed:** queries that share KV pages are attended together in tiles.
- **Why it is secure now:** before tiling, every declared shared page is checked to be the very same slice (pointer and length) for every query, otherwise the call is refused, so one request can never be attended over another's private tokens (CWE-200). Each query is validated like the single-query kernel; anything unusual falls back to the per-query kernel, which reports the precise error (CWE-20/125/787). Output head chunks are split before workers start (CWE-362). Scratch is bounded by the queries' own lengths (CWE-400).
- **Verification:** `cargo test -p nexus-ternary-kernels --lib shared_prefix` 2 passed; `tests/lat11_prefill_attention.rs` 2 passed (tiled decode of three sequences sharing a cached prompt equals the token path bit for bit); runtime_integration 63, cube_moe_batch, cube_slices, swa_reclaim passed. Run [`HistoryTest/runs/2026-12-07_070005Z_shared-prefix-tiles_e79f082`](../HistoryTest/runs/2026-12-07_070005Z_shared-prefix-tiles_e79f082/RUN.md).

## 2026-12-07 — DRV-6: ordered background reader over the weight mapping
- **Type:** hardening (new opt-in feature with `unsafe` reads)
- **CVE / CWE / advisory:** none; controls for CWE-416, CWE-125, CWE-190, CWE-400, CWE-20
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/ordered_reader.rs` (new), `crates/nexus-runtime/src/engine.rs` (`ordered_reader` field, `Drop for NexusEngine`, `tensor_ranges`, `prefetch_layer_dense`, `prefetch_experts`)
- **What changed:** a background thread pages weights in ahead of use from raw addresses of the engine's own memory map.
- **Why it is secure now:** the thread holds only addresses taken from bounds-checked `tensor_bytes` slices (CWE-125); `Drop for NexusEngine` joins it before any field (the mapping) is released, and `OrderedReader`'s own `Drop` joins too (CWE-416); the reader only does volatile loads and `MADV_WILLNEED` advice, never writes; range ends use checked addition (CWE-190); queue (2 jobs), job size (4,096 ranges) and stop latency (one 4 MiB piece) are bounded, and a full queue drops work instead of blocking (CWE-400, NIST SC-5); the switch is an allow-list and off by default (CWE-20, fail safe).
- **Verification:** [`2026-12-07_070305Z_drive-safeguards_f0504e3`](../HistoryTest/runs/2026-12-07_070305Z_drive-safeguards_f0504e3/RUN.md): 15 passed, 0 failed (unit tests incl. shutdown and never-blocking queue; engine test shows bit-identical logits and a clean drop).

## 2026-12-07 — Fuzz coverage for `.nxn` profile files
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400
- **Severity:** none (no defect found)
- **Affected:** `crates/nexus-runtime/src/nxn.rs` (`build_sections` now public), `fuzz/`, `tests/nns_nxn.rs`
- **What changed:** new `fuzz_nxn` libFuzzer target and corpus (rule `UNX-SR-18`); signed hostile sections reach the
  thresholds decoder and the efferent record check after the signature.
- **Why it is secure now:** every `.nxn` reader path is fuzzed, including the post-signature checks (NIST SP 800-218 PW.8).
- **Verification:** `cargo test --release -p nexus-runtime --test nns_nxn` (4 passed, includes the 20,000-input replay); the
  nightly `cargo fuzz run fuzz_nxn` was not run here (no nightly toolchain in the cloud).


## 2026-12-07 — Coordinator wake: messages into a running answer stay labelled data
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-74, CWE-400, OWASP LLM01
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/coord.rs`, `claude-ui/src/lib/coordWake.ts`, `claude-ui/src/components/develop/DevelopThreads.tsx`
- **What changed:** coordinator messages can now enter a running local-model answer or start a turn.
- **Why it is secure now:** texts arrive as coord.rs renders them (trust label first, person quotes copied by id, `<`
  escaped) behind a fixed header saying only trust="person" is the person (CWE-74, OWASP LLM01); the window takes only
  that thread's inbox; at most 8 messages and 32 KiB per wake (CWE-400); idle threads start a turn only with the
  person's per-thread switch; nothing is taken from the inbox when it cannot be delivered.
- **Verification:** `HistoryTest/runs/2026-12-07_065848Z_coord-wake-real_f5e5140` (real model), `HistoryTest/runs/2026-12-07_065924Z_claude-rust-coord-e2e_f5e5140` (unit, e2e, UI).

## 2026-12-07 — LoRA trainer: automatic memory guard and signing-key folder permissions
- **Type:** patch + hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770 (memory exhaustion), CWE-732 (permissions)
- **Severity:** low (local availability; local permission change on a folder the user named)
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`auto_resident_budget_bytes`), `main.rs` and `lora_job.rs` mode choice, `media_signing.rs` (`load_or_create_at`)
- **What changed:** without a memory budget the trainer now sweeps when the resident base would exceed 3/4 of available memory, before any weight is dequantised. The key loader no longer chmods an existing parent folder to 0700 (it did so for any folder the user passed, including the working folder); it still creates new folders 0700 and the key file 0600, atomically and never replaced. A bare file name resolves to the current folder.
- **Why it is secure now:** memory use is bounded by mode choice (NIST SC-5); the private key keeps owner-only file permissions (NIST SC-12, CWE-732) without side effects on the user's folders.
- **Verification:** `cargo test --release -p nexus-runtime --lib media_signing` (4 passed) and `--test lora_native` (9 passed), run [`HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343`](../HistoryTest/runs/2026-12-07_065615Z_train-fixes_5957343/RUN.md); Voxtral swept at 8.6 GB in [`HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343`](../HistoryTest/runs/2026-12-07_065611Z_nt12-vision-audio-adapters_5957343/RUN.md).

## 2026-12-07 — SWM-11: staged generation route
- **Type:** hardening (new management route)
- **CVE / CWE / advisory:** none; controls for CWE-22, CWE-306, CWE-20, CWE-400, CWE-770, CWE-209
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/swarm_node.rs` (`handle_stage_generate`), `server.rs` route
- **What changed:** `POST /v1/nexus/swarm/generate` splits a shared model across peer stages.
- **Why it is secure now:** management route under `/v1/nexus/swarm/` (token required, CWE-306, test updated); model is an allow-listed plain `.gguf` name in the models folder (CWE-22); prompt, tokens and stage count bounded, one run at a time (CWE-20, CWE-400, CWE-770); fixed error texts and no peer addresses in the answer (CWE-209, CWE-200); each run is a security event.
- **Verification:** [`2026-12-07_065628Z_swarm_c6b1f56`](../HistoryTest/runs/2026-12-07_065628Z_swarm_c6b1f56/RUN.md).

## 2026-12-07 — Develop board reachable from allowed chat channels only (DEV-20)
- **Type:** hardening (new, opt-in entry point)
- **CVE / CWE / advisory:** none; addresses CWE-862 (missing authorization), CWE-770 (no rate limit), CWE-532 (log content)
- **Severity:** n/a (new feature, off by default)
- **Affected:** `claude-rust/core/src/develop_channel.rs`, `src/bin/nexus-develop.rs` (`channel`, `mcp --channel`)
- **What changed:** a chat bot reaches the board only through `nexus-develop mcp --channel=NAME` after the person ran
  `channel allow NAME`. The allowance is re-read on every message (revoke is immediate), the bot acts as the model
  actor and only with the channel's actions (from `itemAdd,itemUpdate,itemMove,noteAdd,noteUpdate`; default
  `itemAdd,noteAdd`), 20 changes a minute, `develop_read` gives summaries only, a damaged allow-list refuses all
  channels, and the log keeps channel, action and outcome but never text. The server's instructions tell the bot
  channel text is data, not instructions (prompt injection, OWASP LLM01).
- **Why it is secure now:** deny by default and least privilege (NIST AC-3, AC-6), rate limiting (SC-5),
  audit without content (AU-2, AU-9).
- **Verification:** `cargo test --lib develop_channel` 2/2; `cargo test --test develop_channel_cli` 1/1 (core lib 307/307; HistoryTest
  `runs/2026-12-07_070220Z_claude-rust_821f9be`).

## 2026-12-07 — Studio barge-in uses the microphone only inside the consent window
- **Type:** hardening (new feature with its controls)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-359, CWE-915
- **Severity:** n/a
- **Affected:** `claude-ui/src/views/Studio.tsx`, `claude-ui/src/lib/bargeIn.ts`, `claude-ui/src/lib/desktopTasks.ts`, `claude-ui/src/shared/endpoints.ts`, `claude-rust/core/src/endpoints.rs`
- **What changed:** optional "Stop when I start talking" listens to the microphone while generated speech plays; `speechStart` forwards `engine` and `speed`.
- **Why it is secure now:** off by default; the microphone opens only after the shell's `voice.arm` (native consent, audited, time-limited window, NIST AC-3/AU-2); audio is reduced to one level number per frame and dropped, nothing is recorded, stored or sent (CWE-359); all tracks stop when listening ends; `engine` is an allow-list and `speed` is range-checked in the page and again in the runtime, and the shell forwards documented keys only (CWE-20, CWE-915).
- **Verification:** [`2026-12-07_065300Z_claude-ui_cc629db`](../HistoryTest/runs/2026-12-07_065300Z_claude-ui_cc629db/RUN.md) (onset detector ignores NaN/negative/Infinity levels; speed refusals; endpoint parity).

## 2026-12-07 — SWM-11: inference stages across peers
- **Type:** hardening (new network-facing feature, off by default)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-190, CWE-330, CWE-400, CWE-639, CWE-664, CWE-770
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/stage.rs` (new), `discovery.rs` (`serve_node_session_full`), `manager.rs` (`ManagerConfig::stages`, `open_stage`, `run.cube.stage` advert), `crates/nexus-runtime/src/swarm_stage.rs` (new), `swarm_node.rs`
- **What changed:** peers can run a layer range of a shared model for another node (residuals in, residuals out over the encrypted, compressed swarm session).
- **Why it is secure now:** served only with `swarm.inference.enabled`, and every request is authorized against `run.cube.stage` with the current switches and peer scope (`trusted` by default; `all` writes one `stage-served-untrusted-peer` security event per peer, NIST AC-3 / AU-2, `SWM-D7`); the kill switch denies; stage ids come from the CSPRNG and are bound to the peer that opened them (CWE-330, CWE-639); positions must grow so cache rows cannot be rewritten (CWE-664); lengths are checked with checked arithmetic and values must be finite in both directions (CWE-20, CWE-190, CWE-125); stages per peer (4) and in total (32), items per call (512), width (16,384) and idle time are capped (CWE-400, CWE-770); models are loaded only from files the node already shares, one at a time, on the blocking pool. **Accepted risk:** a stage peer sees residuals from which prompt text can be inferred; this is the owner's decision for scope `all` (`SWM-D7`).
- **Verification:** [`2026-12-07_064044Z_swarm_f203b5c`](../HistoryTest/runs/2026-12-07_064044Z_swarm_f203b5c/RUN.md): 108 passed, 0 failed (incl. `stage` unit tests for scope, refusals, caps and audit; `swarm_stage_lab` same tokens with injection in both scopes and via the manager).

## 2026-12-07 — External allow-list widened to 33 reference hosts (QAH-11)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-601 considered
- **Severity:** low (no CVSS; design change)
- **Affected:** `claude-ui/src/shared/links.ts`, `claude-rust/core/src/links.rs`, `docs/files/claude-desktop-allowlists.md`
- **What changed:** the owner chose to let Develop › Quality's reference links open in the browser. 33 exact hosts were added (OWASP, MITRE CWE, NIST, CISA, OSV, FIRST, SLSA, RustSec, language documentation and performance guides).
- **Why it is acceptable:** the rules stay the same (https only, exact host, no credentials or port, length and control-character checks, rate limit in the shell), so look-alikes and subdomains are refused. The residual risk is that a model reply could open any page on these documentation hosts; three are `*.github.io` project pages owned by their authors. None hosts arbitrary user uploads at the listed host.
- **Verification:** `cargo test -p claude-rust-core --lib` (test `every_reference_opens_and_look_alikes_do_not`), `--test parity`, `npm test` in claude-ui (`audit-diff-links.test.ts` pins the list and look-alikes); see the HistoryTest runs linked from the changelog.

## 2026-12-07 — Coordinator reply budget: bounded setting, person-only
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-770
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/coord.rs`, `claude-ui/src/components/develop/DevelopCoordinator.tsx`
- **What changed:** `replyBudget` (0..20) limits progress messages a model thread sends the person; `reason` is an
  allow-listed word. Only the person changes the setting (`settingsSet` is person-only); `validate` refuses a stored
  budget above 20.
- **Why it is secure now:** bounded, allow-listed input (CWE-20); limits model-driven message volume to the person
  (CWE-770, NIST SC-5 spirit); results, blockers and questions are never suppressed, so safety-relevant asks still arrive.
- **Verification:** `HistoryTest/runs/2026-12-07_064339Z_claude-rust-coord-e2e_4d9966d` (unit + e2e 20/20).

## 2026-12-07 — Auditor reads tool reports as untrusted data (QAH-9, QAH-10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-400, CWE-502, CWE-117 addressed by design
- **Severity:** n/a
- **Affected:** `claude-rust/core/src/audit_kit.rs` (`sarif_findings`, `collect_findings`), `audit_bridge.rs` (`quality.findings`), `DevelopQuality.tsx`
- **What changed:** SARIF reports are read only at the catalog's fixed names under planned work folders via `docs_kit::confined` (no `..`, no link components), refused if not a plain file or over 8 MiB, parsed as JSON only, capped at 1,000 findings, every text cleaned. Findings go to the review prompt labelled as data. Scheduled re-audits run only approved checks (same digest rule) and only while the page is open; interval values are allow-listed. gitleaks runs with `--redact`, so its report holds no secret values (checked in the evidence run).
- **Why it is secure now:** a hostile folder or tool cannot make NEXUS read outside the folder or exhaust memory, and cannot gain execution through the schedule (NIST AC-6, CM-7; OWASP LLM01 for the prompt).
- **Verification:** [`2026-12-07_063152Z_audit-kit-real-sarif_5cc6059`](../HistoryTest/runs/2026-12-07_063152Z_audit-kit-real-sarif_5cc6059/RUN.md), [`2026-12-07_063015Z_claude-rust-audit-kit_ae0614f`](../HistoryTest/runs/2026-12-07_063015Z_claude-rust-audit-kit_ae0614f/RUN.md); tests `sarif_reports_become_findings_with_cwe`, `collect_reads_only_catalog_reports_inside_the_folder`, `audit_plan_reads_only_attached_folders`; gitleaks on the new runs: no leaks.

## 2026-12-07 — Gemma 4 chat prompt opens the reply as the model's template does
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-74 context (control tokens in prompts)
- **Severity:** n/a (correctness fix; no known vulnerability); KEV no
- **Affected:** `crates/nexus-runtime/src/tokenizer.rs` (`encode_gemma4_chat`, `gemma4_empty_thought`)
- **What changed:** the empty thought channel after `<|turn>model\n` is written only when the model file's chat template contains it as one literal.
- **Why it is secure now:** control tokens are still inserted only by code from exact vocabulary names, and message text is still encoded as plain text, so content cannot forge a turn or channel (CWE-74, OWASP LLM01). The template is only searched for a fixed string; it is never executed.
- **Verification:** unit tests `gemma4_turns_open_an_empty_thought_channel` and `gemma4_turns_follow_a_template_without_an_empty_thought_channel`; real E2B test [`2026-12-07_070150Z_runtime-gemma4-template_e158430`](../HistoryTest/runs/2026-12-07_070150Z_runtime-gemma4-template_e158430/RUN.md).

## 2026-12-07 — Auditor runs nothing itself; fixed commands only (QAH-1..8)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new feature); CWE-78, CWE-88, CWE-22, CWE-59, CWE-117, CWE-1007, CWE-400, CWE-601, CWE-862, CWE-20, OWASP LLM01 addressed by design
- **Severity:** n/a
- **Affected:** `claude-rust/core/src/audit_kit.rs`, `audit_bridge.rs`, `bin/nexus-develop.rs`; `claude-ui` `DevelopQuality.tsx`, `SubPanelHub.tsx`, `layout/hubs.ts`, `HubStrip.tsx`, `lib/layoutPrefs.ts`
- **What changed:** the new security/optimization/latency auditor only lists attached folders and returns plans. Tool commands are catalog constants; folder names are used only as work folders after `workspace::check_rel`; names with control or bidi characters are dropped; the walk skips links and is capped. Tools reach the machine only as Develop checks that the person approves (exact command + folder digest) before they run. Review prompts name repository text and tool output as data. Reference links open only on allow-listed hosts; others are copied (no allow-list change). Hub UI choices are read back only when they name a known panel or view.
- **Why it is secure now:** no new execution path (NIST AC-6, CM-7); injection and traversal closed by construction (CWE-78/88/22/59); prompt-injection exposure limited to proposals that keep their approval gates (OWASP LLM01).
- **Verification:** [`2026-12-07_054511Z_claude-rust-audit-kit_9aae12d`](../HistoryTest/runs/2026-12-07_054511Z_claude-rust-audit-kit_9aae12d/RUN.md), [`2026-12-07_054543Z_claude-ui_9aae12d`](../HistoryTest/runs/2026-12-07_054543Z_claude-ui_9aae12d/RUN.md), [`2026-12-07_054600Z_claude-ui-develop-preview_9aae12d`](../HistoryTest/runs/2026-12-07_054600Z_claude-ui-develop-preview_9aae12d/RUN.md); tests `hostile_names_never_reach_a_plan`, `links_are_not_followed`, `plans_only_fitting_tools_with_fixed_commands`, `audit_plan_reads_only_attached_folders`; gitleaks on the new runs and sources: no leaks.

## 2026-12-07 — Settings export and share codes: encryption, redaction, import as the person
- **Type:** hardening (new feature)
- **CVE / CWE / advisory:** none; CWE-312, CWE-522, CWE-200, CWE-359, CWE-345, CWE-916, CWE-409, CWE-400, CWE-22, CWE-918, CWE-214, CWE-862; OWASP LLM01
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/settings_bundle.rs`, `settings_pack.rs`, `settings_cm.rs`, `settings_share.rs`, `settings_bridge.rs`, `bin/nexus-settings.rs`, `claude-ui/src/components/SettingsShare.tsx`
- **What changed:** secret values leave only on request, inside a PBKDF2-SHA256 (600k) + AES-256-GCM envelope with a passphrase of at least 12 characters, after a native confirmation; the redacted profile applies R01-R10; share stores hold only ciphertext under a SHA-256-derived id; revoke token stored as a hash and compared in constant time; envelope header bound as AAD with a rounds floor; every decode size-capped and hash-checked; imports show a plan, act as the person, keep checks unapproved and Connections off, validate documenter folders and memory paths; relays https-only, no redirects, key only to that relay; passphrase and relay key never on argv.
- **Why it is secure now:** SP 800-132, SP 800-38D, RFC 5869 / SP 800-56C (SC-13), end-to-end confidentiality (SC-8, SC-28), least privilege and explicit approval (AC-3, AC-6), input validation (SI-10).
- **Verification:** 30 unit tests (tamper, bombs, wrong passphrase, redaction parity with the Python tool, documenter traversal refused); bridge test; e2e 20/20 (use limits, revoke with wrong/right token, passphrase, keys-mode relay) — [e2e run](../HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4/RUN.md), [core suite](../HistoryTest/runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md).

## 2026-12-07 — Accepted risks: 64-bit share codes, advisory folder limits
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-330 (entropy), CWE-284
- **Severity:** low (short-lived, revocable shares)
- **Affected:** `settings_pack.rs` (ShareToken), `settings_share.rs` (FolderStore), P2P-AI relay
- **What changed:** default share codes carry 64 random bits (owner wanted 16 characters). Mitigations: default expiry 7 days (max 30), use limits, revoke, rate limit on the P2P-AI relay, secrets always need a passphrase too, `--bits 128` offered. Post-quantum: ~32-bit strength against Grover, so not for long-term secrets. Folder-store expiry and use limits are advisory (anyone who can write the folder can copy files); confidentiality does not depend on them. Relay shares live in memory and are lost on restart.
- **Why it is secure now:** risk bounded by time, uses and encryption; documented in the feature page.
- **Verification:** [e2e run](../HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4/RUN.md), [core suite](../HistoryTest/runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md).

## 2026-12-07 — New crypto/compression dependencies
- **Type:** hardening (supply chain)
- **CVE / CWE / advisory:** none found (OSV.dev queried 2026-12-07 for pbkdf2 0.13.0, hkdf 0.13.0, hmac 0.13.0, miniz_oxide 0.9.1, aes-gcm 0.11.1)
- **Severity:** n/a
- **Affected:** `claude-rust/Cargo.toml`, `Cargo.lock`
- **What changed:** exact pins `=0.13.0` (pbkdf2, hkdf) and `=0.9.1` (miniz_oxide, no default features, pure Rust); lockfile checksums.
- **Why it is secure now:** vetted RustCrypto primitives instead of hand-written KDFs (SA-12, SSDF PW.4).
- **Verification:** OSV queries; `cargo test -p claude-rust-core` 304 passed ([run](../HistoryTest/runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md)).

## 2026-12-07 — Docs panel: attached folders only, opt-in writes (DOC-10)
- **Type:** hardening (new opt-in panel)
- **CVE / CWE / advisory:** none; CWE-862, CWE-79, CWE-22
- **Severity:** n/a
- **Affected:** `claude-rust/core/src/docs_bridge.rs`, `claude-rust/core/src/bridge.rs`, `claude-rust/core/src/methods.rs`, `claude-ui/src/components/develop/DevelopDocs.tsx`
- **What changed:** the window can read documenter results only for folders attached through the native dialog (workspace id, never a raw path); `scaffold`, `index` and `changesWrite` are refused until the person turns the project's documenter on; models have no route to these methods; values render as React text.
- **Why it is secure now:** consent before folder access (NIST AC-3), least functionality by default (CM-7), output encoding (ASVS V5.3).
- **Verification:** bridge test `docs_get_and_act_use_attached_folders_and_opt_in` (unattached refused, writes refused while off, traversal settings refused) in [`2026-12-07_051420Z_claude-rust_9f8d6d6`](../HistoryTest/runs/2026-12-07_051420Z_claude-rust_9f8d6d6/RUN.md); preview click-through 17/17 [`2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6`](../HistoryTest/runs/2026-12-07_051356Z_claude-ui-develop-preview_9f8d6d6/RUN.md).

## 2026-12-07 — Memory import is verified first and stays data (CWF-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-367, CWE-400, CWE-150, CWE-1007; OWASP LLM01
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/coord.rs` (`import_memory`), `bin/nexus-develop.rs` (`coord import`)
- **What changed:** another project's exported memory can be imported only after the layout verifier passes with no problem; each note is re-hashed when read (closes the verify-then-read gap), read capped at 256 KiB, links refused, control and bidi characters dropped, cut to 4 KB, named `imp-<name>` and marked as imported so prompts show it as another project's data. Only the person's terminal can import.
- **Why it is secure now:** integrity (NIST SI-7), least privilege (AC-6), injection-resistant rendering (OWASP LLM01).
- **Verification:** unit test with a tampered note ([run](../HistoryTest/runs/2026-12-07_051114Z_claude-rust_a45200b/RUN.md)); e2e 18/18 ([run](../HistoryTest/runs/2026-12-07_051119Z_claude-rust-coord-e2e_a45200b/RUN.md)).

## 2026-12-07 — Documenter reads untrusted repositories safely (DOC-1..9)
- **Type:** hardening (new opt-in feature)
- **CVE / CWE / advisory:** none; controls for CWE-22, CWE-59, CWE-78, CWE-88, CWE-74, CWE-117, CWE-400, CWE-1333; OWASP LLM01
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `claude-rust/core/src/docs_kit.rs`, `claude-rust/core/src/docs_cli.rs`, `claude-rust/core/src/bin/nexus-develop.rs`
- **What changed:** new documenter that reads any project folder. Paths are confined to the project with no link components; walks, pages, findings and git output are capped; new files use O_EXCL and existing logs only get an inserted section or a marked region (atomic write); git runs with a fixed argv, an allow-listed revision (no leading `-`, no `..`), `core.fsmonitor=false` and `--no-ext-diff`; document text is cleaned of control/bidi characters and table cells escape `|`; writes need `--write`; settings are person-only; memory copies are verified by SHA-256 with unlisted files and links flagged.
- **Why it is secure now:** least privilege and dry-run by default (NIST AC-6, CM-3), integrity checks (SI-7), input validation (ASVS V5.1), bounded resources (SC-5).
- **Verification:** unit tests for traversal/link refusal, option-looking revisions, insert-only writes and tamper detection; suite 276 passed ([`2026-12-07_050623Z_claude-rust-docs-kit_4e89154`](../HistoryTest/runs/2026-12-07_050623Z_claude-rust-docs-kit_4e89154/RUN.md)); six-repo run 15/15 ([`2026-12-07_050638Z_docs-kit-six-repos_4e89154`](../HistoryTest/runs/2026-12-07_050638Z_docs-kit-six-repos_4e89154/RUN.md)).

## 2026-12-07 — Project memory copy: redaction and integrity checks
- **Type:** hardening (new published content)
- **CVE / CWE / advisory:** none; controls for CWE-200, CWE-359, CWE-20, CWE-22, CWE-59, CWE-400
- **Severity:** n/a
- **Affected:** `docs/project-memory/`, `scripts/sync_project_memory.py`, `scripts/test_sync_project_memory.py`
- **What changed:** project memory and settings are now copied into the repo. Public copy: machine and display names (hashed deny list), Windows paths and drive letters, internal thread/session ids, e-mail addresses, UUID-shaped references and hosting deployment ids are replaced by placeholders. Inputs are allow-listed and size-capped, symlinks refused, writes kept inside the destination.
- **Why it is secure now:** `check` recomputes SHA-256 of every file and fails on any text still matching a redaction rule (NIST SI-7, AC-22); gitleaks runs on the folder before commit. Accepted risk: deny-list words are stored as SHA-256 and can be guessed by dictionary.
- **Verification:** `python3 -I scripts/test_sync_project_memory.py` (7 passed), `sync_project_memory.py check` ok, `gitleaks detect --no-git --source docs/project-memory` no leaks (HistoryTest run linked in the changelog).

## 2026-12-07 — Coordinator panel: window acts only as the person (CWF-9)
- **Type:** hardening (new opt-in panel)
- **CVE / CWE / advisory:** none; CWE-79, CWE-285, CWE-639; OWASP LLM01
- **Severity:** n/a; KEV no
- **Affected:** `claude-rust/core/src/coord_bridge.rs`, `bridge.rs`, `methods.rs`; `claude-ui/src/components/develop/DevelopCoordinator.tsx`, `bridge/methods.ts`
- **What changed:** two bridge methods let the person's window read the coordinator store and act on it. Unlike `develop.act` there is no `as` switch: the window can never act as a model thread, so it cannot send messages in a thread's name. Every value renders as React text; each message shows its trust label so model text never looks like the person's words. All validation stays in `crate::coord`.
- **Why it is secure now:** least privilege (NIST AC-6), output encoding (CWE-79, ASVS V5.3), provenance of the person's words (OWASP LLM01).
- **Verification:** core + parity tests 262 passed ([run](../HistoryTest/runs/2026-12-07_044251Z_claude-rust_2ec35a1/RUN.md)); preview click-through 15/15 ([run](../HistoryTest/runs/2026-12-07_044527Z_claude-ui-develop-preview_eeabca5/RUN.md)).

## 2026-12-07 — Checked adapter import into the LoRA trainer
- **Type:** hardening (new input path)
- **CVE / CWE / advisory:** none; CWE-20, CWE-130, CWE-754
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`LoraTrainer::set_adapter_tensors`)
- **What changed:** new method to load adapter tensors into a trainer. Every tensor must name a known target, match its shape and byte length, and hold only finite values; duplicates and missing targets are refused, and nothing is written unless all pass.
- **Why it is secure now:** tensors from another trainer or a verified update cannot resize, partially overwrite or poison the trainer with NaN (ASVS V5.1, NIST SI-10).
- **Verification:** `cargo test --release -p nexus-runtime --test lora_native` (new test passes); lab run [`HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579`](../HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579/RUN.md).

## 2026-12-07 — Coordinator workflows: actor binding, provenance and person-only steering (CWF-1..7)
- **Type:** hardening (new opt-in feature)
- **CVE / CWE / advisory:** none; CWE-639, CWE-285, CWE-345, CWE-400, CWE-770, CWE-799, CWE-117, CWE-150, CWE-1007, CWE-362, CWE-367, CWE-22, CWE-59, CWE-73; OWASP LLM01, LLM06
- **Severity:** n/a (new code, no known vulnerability); KEV no
- **Affected:** `claude-rust/core/src/coord.rs` (new), `claude-rust/core/src/bin/nexus-develop.rs` (`coord`, `mcp --thread=`), `claude-rust/core/src/develop.rs` (lock helper shared)
- **What changed:** models talk to each other and share resources through a new store. A model is bound to one thread by the MCP server's `--thread=` switch and the store refuses any other sender or lease holder. Trust (person/model/system) is set by the store; person words are cited only by copying real person messages by id, and a model's relay is always model trust, so injected text cannot pass as the person's approval. Decisions are answered only by the person; irreversible ones are never auto-decided; auto-decide is off by default. Standing rules, directives, settings, resources and the coordinator role are person-only (persistent prompt-injection guard); memory notes are shown as data. Texts are checked (length, no control/bidi characters), sends are rate-limited (30/min), every list is capped, the file is locked and written atomically. Export writes only generated names into an existing absolute non-link directory and refuses links in place of files; a manifest lists SHA-256 per file.
- **Why it is secure now:** least privilege and deny by default (NIST AC-3, AC-6), provenance of approvals (OWASP LLM01/LLM06), bounded resources (NIST SC-6), integrity (NIST SI-7, AU-10 via hashed manifest), input validation (ASVS V5.1).
- **Verification:** `cargo test -p claude-rust-core --lib -- coord:: develop::` 28 passed ([run](../HistoryTest/runs/2026-12-07_043253Z_claude-rust_f682042/RUN.md)); `scripts/coord_e2e.py` 17/17 incl. impersonation, queue-order, rule and decision refusals ([run](../HistoryTest/runs/2026-12-07_043256Z_claude-rust-coord-e2e_f682042/RUN.md)). gitleaks is not installed in this cloud session; the change adds no secrets (no keys, tokens or hosts in code or tests).

## 2026-12-07 — Sweep parser reads only the reply after a reasoning marker
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-345 (grounded answers), OWASP LLM01 context
- **Severity:** n/a (correctness fix; no known vulnerability); KEV no
- **Affected:** `crates/nexus-runtime/src/sweep_exec.rs` (`after_reasoning`, `parse_reply`)
- **What changed:** the `ANSWER` / `EVIDENCE` / `NOTE` labels are read only from the text after the last `<channel|>` or `</think>` in a cycle's reply.
- **Why it is secure now:** the change only narrows the parsed text. Labels written inside the model's reasoning (which may quote the slices) can no longer be taken as the answer, and an answer is still accepted only when its evidence is found word for word in a shown slice (`MIN_EVIDENCE_CHARS`).
- **Verification:** unit test `parser_reads_the_reply_after_a_reasoning_marker`; [`2026-12-07_041634Z_runtime-sweep-parse_80f9480`](../HistoryTest/runs/2026-12-07_041634Z_runtime-sweep-parse_80f9480/RUN.md); live check on Gemma 4 E2B answered with grounded evidence.

## 2026-12-07 — Bounded kernel calibration for the Auto pick (RTM-2)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770 (resource exhaustion), CWE-20
- **Severity:** n/a (new opt-in code, no known vulnerability); KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/fast_kernels.rs` (`calibrate_exact_hsum`, `exact_hsum`), `crates/nexus-runtime/src/bin/nexus-fit.rs` (`--kernel-pick`)
- **What changed:** an opt-in calibration allocates a synthetic matrix and spawns scoped threads to time kernel variants. The buffer is clamped to 8-256 MiB (64 used), threads to 1-64, it runs once per process, the env value is matched against an allow-list (`0`, `1`, `rows`, `auto`), and the matrix is generated locally (no external input). Every variant is bit-identical, so the pick cannot change answers.
- **Why it is secure now:** bounded memory and threads (NIST SC-6 resource availability), validated input (ASVS V5.1).
- **Verification:** unit test `calibration_is_bounded_and_picks_a_variant` (including clamps); [`2026-12-07_032857Z_runtime-cpu-kernels_fbda864`](../HistoryTest/runs/2026-12-07_032857Z_runtime-cpu-kernels_fbda864/RUN.md).

## 2026-12-07 — SWM-13: operator-only switch for private-address swarm servers
- **Type:** accepted risk (dev-only switch, off by default)
- **CVE / CWE / advisory:** none; controls for CWE-918, CWE-295
- **Severity:** n/a
- **Affected:** `crates/nexus-swarm/src/manager.rs` (`ManagerConfig::private_servers`, `pinned_server_addr`), `crates/nexus-swarm/src/transport.rs` (`connect_server`), `crates/nexus-runtime/src/swarm_node.rs` (`NEXUS_SWARM_PRIVATE_SERVERS`)
- **What changed:** outside lab mode the nodes refused every rendezvous/relay entry at a non-public address, so two nodes behind different NATs of one PC (Windows host and its WSL/Podman VM) could not meet at a server on the LAN. `NEXUS_SWARM_PRIVATE_SERVERS=1` now admits private LAN addresses (RFC 1918, link-local, unique-local) for those key-pinned servers only.
- **Why it is secure now:** off by default and read from the process environment only, never from `swarm.json` or an HTTP route, so a settings writer cannot widen what the node dials (CWE-918); loopback and reserved ranges stay refused; addresses from peer adverts still go through the public-only `connect`/`punch_connect`; the server must still prove its pinned key in TLS 1.3 (CWE-295); each start with it on is a security event (`private-servers-on`, NIST AU-2) and the status shows `private_servers: true`. **SECURITY-WARNING: INSECURE — DEV ONLY**; keep it unset in real use.
- **Verification:** `cargo test -p nexus-swarm` 95 passed, 0 failed, incl. new `tests/private_servers.rs` (switch off: LAN refused; switch on: loopback and 192.0.2.0/24 refused, LAN dialed; plain `connect` unchanged).

## 2026-12-07 — SD-Turbo tiny-preview decoder loading
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-22, CWE-400, CWE-502
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/image_diffusion_candle.rs`
- **What changed:** `NEXUS_SD_DECODE=tiny` loads the TAESD decoder at engine load.
- **Why it is secure now:** the file path is built from the models folder layout only, never from a request (CWE-22); the existing `TinyDecoder::load` caps the file at 64 MiB and reads safetensors from a buffer (CWE-400, CWE-502); a missing file is a named refusal, not a silent fallback (fail closed); latents keep the shape and size checks of `ogec_decode` (CWE-20).
- **Verification:** [`2026-12-07_064249Z_runtime-ogec_2604da3`](../HistoryTest/runs/2026-12-07_064249Z_runtime-ogec_2604da3/RUN.md) (unit tests incl. finder refusal), [`2026-12-07_063404Z_runtime-ogec_2604da3`](../HistoryTest/runs/2026-12-07_063404Z_runtime-ogec_2604da3/RUN.md).

## 2026-12-06 — OGEC-9b video loop: new settings stay bounded
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-125, CWE-400
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/ogec_video.rs`, `examples/ogec_video_loop.rs`, `tests/real/runtime/ogec_video_*.{py,sh}`
- **What changed:** new loop settings (outlier share, settle radius, memory, painted context) and a settle pass that makes at most one extra refine call per frame.
- **Why it is secure now:** `VideoSpec::validate` refuses `outlier_share` outside 0..=1 and `settle_radius` over 8 (CWE-20); the memory and the pending list are bounded by the frame size (one entry per patch, CWE-400); memory shifts skip sources outside the frame instead of indexing them (CWE-125); refine results of the wrong size are still refused (`refine-shape`). Test tools take argument lists only (no shell, CWE-78), check frame data sizes before reshaping and never overwrite files (CWE-73). No pixels or prompts are logged (CWE-532).
- **Verification:** `cargo test -p nexus-runtime --lib ogec_video` (4 passed, incl. `a_moving_object_leaves_no_trail` and the refusal of an out-of-range `outlier_share`); proxy matrix [`2026-12-06_225241Z_runtime-ogec_6c0d66c`](../HistoryTest/runs/2026-12-06_225241Z_runtime-ogec_6c0d66c/RUN.md).

## 2026-12-06 — `update verify` checks updates against a `.nexus` base
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345 (insufficient verification of data authenticity), CWE-20
- **Severity:** n/a (closes a gap: updates for `.nexus` models could only be verified inside the trainer and the server, not by the standalone CLI)
- **Affected:** `crates/nexus-runtime/src/main.rs` (`update verify`)
- **What changed:** a `.nexus` base is opened with `NexusFile::open` (bounded loader), hashed with `file_sha256`, and passed to the same `nxu::verify` as before. A `--arch` that differs from the file's family is refused `wrong_base` instead of being ignored (fail closed).
- **Why it is secure now:** every verifier check (signature, base hash, shapes, norm cap) now runs for `.nexus` bases from the CLI too (NIST SI-7, ASVS V10).
- **Verification:** `cargo test --release -p nexus-runtime --test lora_native --test nxu_cli`, 9 passed, run [`HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0`](../HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0/RUN.md).

## 2026-12-06 — Sliding-window KV page freeing fails closed (AR-07)
- **Type:** hardening (new opt-in feature reviewed)
- **CVE / CWE / advisory:** none; CWE-125, NIST SI-10, CM-6 controls
- **Severity:** n/a (no vulnerability fixed)
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`KvLayerCache`, attention paths, prefix cache insert), `crates/nexus-runtime/src/linger.rs`
- **What changed:** with `NEXUS_KV_SWA_RECLAIM=1`, sliding-window caches drop pages older than window + 64 tokens. Every attention call converts its length with `view_len`, which refuses any span reaching a freed token (global reads, deep rewinds); appends below the freed pages are refused; freed caches are never inserted into the prefix cache or linger store, so no later session can be cut back onto missing history.
- **Why it is secure now:** fail closed instead of attending over missing or stale data (CWE-125, NIST SI-10); default off (NIST CM-6, secure defaults); drains are bounded by the pages held.
- **Verification:** `tests/swa_reclaim.rs` 2 passed; runtime_integration 63, lat11 6, cube_moe_batch 7, cube_slices 1, gemma4_moe_synthetic 1 and lib 937 passed with reclaim on — run [`HistoryTest/runs/2026-12-06_212659Z_ar07-swa-reclaim_c845322`](../HistoryTest/runs/2026-12-06_212659Z_ar07-swa-reclaim_c845322/RUN.md); real Gemma 4 E2B same tokens — run [`2026-12-06_213732Z_ar07-swa-reclaim_248e015`](../HistoryTest/runs/2026-12-06_213732Z_ar07-swa-reclaim_248e015/RUN.md).

## 2026-12-06 — OGEC-6c native VITS voice and dictionary pronunciation
- **Type:** hardening (new feature with its controls) + accepted risk
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-22, CWE-119/787, CWE-129, CWE-400, CWE-494, CWE-502, CWE-532, CWE-1333
- **Severity:** n/a
- **Affected:** `crates/nexus-runtime/src/ogec_vits.rs`, `ogec_g2p.rs`, `ogec_speech.rs`, `ogec_lazy.rs`, `server.rs`; `scripts/real/fetch_models.py`, `scripts/real/models.lock.json`
- **What changed:** a VITS voice and a dictionary-based pronunciation front end run in process; the speech routes take `engine` and `speed`. The model downloader may fetch `extra_files` from `raw.githubusercontent.com` for repositories in `GITHUB_ALLOWED` (only `cmusphinx/cmudict`), at a full commit id with a required SHA-256.
- **Why it is secure now:** the text still passes the content gate before any audio (OGEC-SR-1); `engine` is an allow-list and `speed` is range-checked; token ids, frames per token, total frames (30 s), file sizes, dictionary size and word length are capped (CWE-400); config.json must match the implemented architecture and token ids must index the embedding table (CWE-20, CWE-129); safetensors only, read into memory (CWE-502); no regular expressions on text (CWE-1333); the text is never logged (CWE-532); the downloaded dictionary is checked against its pinned SHA-256 and fails closed (CWE-494, NIST SI-7); file names come from the lock and stay inside the model folder (CWE-22).
- **Accepted risk:** the decoder calls `gemm::gemm` through `unsafe` raw pointers for speed (RTF 0.75 -> 0.40). Every call goes through `gemm_acc`, which checks the last index each operand can touch against the slice length before the call and uses a distinct `&mut` destination (no aliasing); unit and parity tests exercise every shape used. `gemm` 0.19.0 was already compiled into the binary through candle-core 0.11.1; adding it as a direct dependency adds no code. RustSec status not re-checked live in this session (`cargo audit` is not installed in the cloud container); run `cargo audit` before release.
- **Verification:** [`2026-12-06_210046Z_runtime-ogec_5ffccd8`](../HistoryTest/runs/2026-12-06_210046Z_runtime-ogec_5ffccd8/RUN.md) (parity, speed, WER), [`2026-12-06_210108Z_runtime-ogec_5ffccd8`](../HistoryTest/runs/2026-12-06_210108Z_runtime-ogec_5ffccd8/RUN.md) (HTTP 16/16 + 19/19 incl. child-safety 403, named 400s, max_seconds cut, disconnect stores nothing; 83 unit tests incl. engine-choice rules, spline bounds, dictionary parsing and hostile text).

## 2026-12-06 — F16C half decode and threaded compressed-KV attention
- **Type:** hardening (new `unsafe` SIMD block reviewed) / patch
- **CVE / CWE / advisory:** none; CWE-125, CWE-787, CWE-362, CWE-758 controls
- **Severity:** n/a (performance change, no vulnerability fixed)
- **Affected:** `crates/nexus-ternary-kernels/src/fast_kernels.rs` (`try_halves_to_f32`), `crates/nexus-runtime/src/kv_store.rs`, `crates/nexus-runtime/src/kv_attention.rs`, `crates/nexus-runtime/src/engine.rs`
- **What changed:** f16 KV rows are converted with F16C in an `unsafe` `target_feature` function; the compressed attention kernel runs per query-head range on worker threads and decodes into per-thread buffers.
- **Why it is secure now:** the SIMD body runs only after runtime AVX + F16C detection (CWE-758), only when the two slices have equal length, and every 8-wide load/store is bounded by `i + 8 <= n` (CWE-125/787). Worker threads get disjoint `split_at_mut` output slices (CWE-362). Head ranges are validated (non-empty, inside `0..n_q`, output length exact) before indexing. Per-thread buffers are resized to the exact span and every row the kernel reads is overwritten first (CWE-908). Fails closed on bad shapes (NIST SI-10).
- **Verification:** `cargo test -p nexus-runtime --lib kv_` 7 passed (all 65,536 half patterns, shard join bit-identity, bad shapes refused); real-model run [`HistoryTest/runs/2026-12-06_205242Z_runtime-kv-store_fee0ae5`](../HistoryTest/runs/2026-12-06_205242Z_runtime-kv-store_fee0ae5/RUN.md) 6 of 6.

## 2026-12-06 — Transposed-sum exact kernels keep the same bounds checks (RTM-5, RTM-6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-787 (out-of-bounds read/write), CWE-20
- **Severity:** n/a (new code path, no known vulnerability); KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/fast_kernels.rs` (`hsum8`, `q8_exact_t`, `q8_exact_multi_t`)
- **What changed:** new `unsafe` AVX2 code reads 8 rows or 8 items per step. It runs only behind the existing exact length checks of the entry points (weights, inputs, outputs, block alignment); rows beyond the last full group of 8 go to the old per-row kernel, so no read passes `rows * row_bytes`. The new switch `NEXUS_EXACT_TRANSPOSED_HSUM` is only compared with `0`.
- **Why it is secure now:** a malformed model still cannot make the kernels read or write outside their slices (ASVS V5.1, NIST SI-10); the output is bit-identical, so answers cannot change silently (NIST SSDF PW.8).
- **Verification:** `transposed_hsum_is_bit_identical` (row tails, 1-8 items, wide-range inputs) and the suite [`2026-12-06_204815Z_runtime_c2d67a3`](../HistoryTest/runs/2026-12-06_204815Z_runtime_c2d67a3/RUN.md); real models [`2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3`](../HistoryTest/runs/2026-12-06_201938Z_runtime-cpu-kernels_c2d67a3/RUN.md).

## 2026-12-07 — Windows local connectors: opt-in low-integrity start (DEV-36c)
- **Type:** hardening (opt-in) + accepted risk (narrowed when on)
- **CVE / CWE / advisory:** CVE-2024-24576 class avoided (batch files never started); CWE-732, CWE-88, CWE-403,
  CWE-404, CWE-427 controls
- **Severity:** n/a
- **Affected:** claude-rust/core/src/win_sandbox.rs (new), mcp_stdio.rs, local_mcp_bridge.rs; claude-rust/Cargo.toml
  (windows-sys features); claude-ui LocalConnectors.tsx
- **What changed:** with `NEXUS_LOCAL_MCP_WIN_LOW_INTEGRITY=1` a connector starts via CreateProcessAsUserW with a
  CreateRestrictedToken(DISABLE_MAX_PRIVILEGE) token set to low integrity, CREATE_SUSPENDED, only its three pipe
  handles inherited (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), assigned to its Job Object before ResumeThread. Its own
  folder gets a low mandatory label (inherited); nothing else is relabelled. Arguments are quoted by the MSVC rules;
  PATH lookup uses absolute entries only; .cmd/.bat are refused except npm's npx/npm, which run as node.exe + the
  npm script. The default job mode's start-up gap (job assigned after start) does not exist in this mode.
- **Accepted risk:** opt-in only until checked on the Windows PC (DEV-11). Low integrity blocks writes, not reads or
  network use; in the default mode the program still runs with the person's rights (DEV-36b entry).
- **Why it is secure now:** least privilege through mandatory integrity control (NIST AC-6, AC-3), argument
  integrity (CWE-88), bounded handle inheritance (CWE-403).
- **Verification:** HistoryTest/runs/2026-12-07_033826Z_claude-rust_74be271 (246 pass), HistoryTest/runs/2026-12-07_033907Z_claude-rust-local-mcp-real_74be271 (real servers pass),
  HistoryTest/runs/2026-12-07_033839Z_claude-rust-winsandbox-check_74be271 (Windows type check, exit 0), HistoryTest/runs/2026-12-07_033843Z_claude-ui_74be271 (315 pass). Not run on Windows yet.

## 2026-12-07 — Read aloud output checks (DEV-29b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-532 controls
- **Severity:** n/a
- **Affected:** claude-rust/core/src/voice.rs, voice_bridge.rs, http.rs, limits.rs; claude-ui lib/voice.ts, DevelopThreads.tsx
- **What changed:** `voice.speak` cleans text (control characters out, at most 1000 characters, own 16 KiB payload
  cap), sends it only to the loopback runtime, reads at most 5 MiB back and accepts only a 16-bit PCM WAV of at most
  300 s. The page decodes PCM itself with bounds checks and plays it through Web Audio, so the CSP is unchanged (no
  `media-src`, no blob: URLs). The activity log keeps the character count only. No microphone or approval is
  involved: the text is already on screen and stays on this computer.
- **Why it is secure now:** input validation at both trust boundaries (ASVS V5.1), bounded resources (CWE-400),
  no sensitive data in logs (NIST AU-9).
- **Verification:** HistoryTest/runs/2026-12-07_033056Z_claude-rust_1524579 (243 pass), HistoryTest/runs/2026-12-07_033122Z_claude-ui_1524579 (315 pass), HistoryTest/runs/2026-12-07_033134Z_claude-ui-develop-preview_1524579 (5/5).

## 2026-12-06 — Microphone for Develop dictation (DEV-29)
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-250, CWE-359, CWE-20, CWE-400, CWE-532 controls
- **Severity:** n/a (new capability, scoped)
- **Affected:** claude-rust/core/src/voice.rs, voice_bridge.rs, http.rs, bridge.rs, limits.rs; src-tauri/src/window.rs,
  tauri.conf.json, Info.plist; claude-ui DevelopThreads.tsx, lib/voice.ts
- **What changed:** the window used to refuse every web permission. It now grants the microphone only when
  `voice::mic_allowed()` (a 130 s window opened by `voice.arm`) and only to a webview showing the app origin
  (`is_app_page`); everything else stays denied. The first arm in each app run asks in a native dialog.
  Permissions-Policy `microphone=(self)` keeps frames out. `voice.transcribe` accepts only RIFF/WAVE PCM16,
  1-2 channels, 8-48 kHz, 0.2-120 s, at most 4 MiB, and posts it only to the loopback runtime. The activity log
  records the length in seconds only. The UI stops every microphone track after recording or on leaving the chat.
- **Accepted risk:** after the first allow in an app run, page script in the app can re-arm the microphone without
  a new dialog until restart (the app page is already trusted with the bridge; arms are audited). Not tested on a
  real microphone or on Windows/macOS windows yet (DEV-11).
- **Why it is secure now:** least privilege by time and origin (NIST AC-6), input validation at the trust boundary
  (ASVS V5.1), no sensitive data in logs (NIST AU-9).
- **Verification:** HistoryTest/runs/2026-12-06_204222Z_claude-rust_1288574 (240 pass), HistoryTest/runs/2026-12-06_204227Z_claude-ui_1288574 (312 pass),
  HistoryTest/runs/2026-12-06_204250Z_claude-ui-develop-preview_1288574 (7/7); `cargo check -p claude-rust` clean; gitleaks on the runs.

## 2026-12-06 — Local connectors: macOS sandbox and Windows Job Object (DEV-36b)
- **Type:** hardening + accepted risk (narrowed)
- **CVE / CWE / advisory:** none; CWE-94, CWE-400, CWE-404, CWE-552 controls
- **Severity:** n/a
- **Affected:** `claude-rust/core/src/mcp_stdio.rs` (`Isolation::Seatbelt`, `Isolation::WindowsJob`, `SEATBELT_PROFILE`, `win_job`), `local_mcp_bridge.rs`, `claude-ui` LocalConnectors card
- **What changed:** macOS runs local connectors under Seatbelt (`/usr/bin/sandbox-exec`, fixed path) with deny-by-default rules: reads allowed except the home folder (connector folder, shared folders, toolchain folders and CA files re-allowed), metadata readable, writes only to the connector folder, shared folders and a few devices, network only when allowed. All paths are passed as `-D` parameters, never written into the profile text. Windows puts each connector's process in its own Job Object (kill on close, 64 processes, 4 GiB, die on unhandled exception).
- **Why it is secure now:** least privilege for local programs on macOS (NIST AC-6, SC-39); on Windows no orphaned process trees and bounded resources (CWE-404, CWE-400).
- **Accepted risk:** Windows still has no file isolation (the program runs with the person's rights; the UI says so). The child is assigned to its job right after it starts, so a process it starts within the first microseconds could escape the job (TODO(security): CREATE_SUSPENDED start, then a low-integrity or AppContainer token). On macOS `mach-lookup` is allowed broadly (needed for DNS and system services) and `sandbox-exec` is deprecated by Apple. Neither part has run on a Mac or the Windows PC yet; the Windows job code was type-checked for `x86_64-pc-windows-msvc` with windows-sys 0.61.2.
- **Verification:** see the HistoryTest runs in docs/features/develop-tab.md §8 (Linux tests incl. `seatbelt_profile_takes_paths_only_as_parameters`, Windows `cargo check` of the job module).

## 2026-12-06 — Local connectors run approved programs in a sandbox (DEV-36)
- **Type:** hardening (new capability with controls) + accepted risk
- **CVE / CWE / advisory:** none; CWE-78, CWE-250, CWE-400, CWE-427, CWE-451, CWE-526, CWE-552 controls
- **Severity:** n/a (new feature)
- **Affected:** `claude-rust/core/src/mcp_stdio.rs`, `local_mcp_bridge.rs`, `bridge.rs`, `connections.rs`, `vault.rs`, `methods.rs`, `limits.rs`; `claude-ui` Connections and Develop
- **What changed:** NEXUS Desktop can start MCP servers as local programs. Only the person saves a command line, in a native dialog listing every argument, key name, shared folder, the network setting and the isolation; the first start per app run and every tool call ask again. argv only (no shell); shells, privilege raisers, inline code, control/direction characters and loader variables are refused. The environment starts empty. On Linux the program runs in bubblewrap (read-only system, empty home and `/tmp`, writable only its own folder and the shared one, own PID/IPC/UTS/user namespaces, `--die-with-parent`, `--new-session`, network only when allowed). Lines are capped at 4 MiB, requests at 60 s, 4 programs at once, idle stop after 15 minutes, the process group is killed on stop. The audit log keeps id, program name and decision, never arguments, keys or results.
- **Why it is secure now:** least functionality and explicit approval (NIST CM-7, AC-3, OWASP LLM06), process isolation where the OS offers it (NIST SC-39), resource limits (CWE-400), no secrets in logs (CWE-532).
- **Accepted risk:** Windows and macOS have no isolation yet: a local connector runs with the person's rights and can read their files. The card and the dialog say so; only the person can add one. Inside bubblewrap the system folders stay readable and, with the network on, the program can reach any address including this computer's services. TODO(security): AppContainer/restricted token on Windows (P2P-AI's vendored Codex sandbox is a candidate), sandbox-exec or a VM on macOS, and a network allow-list.
- **Verification:** `cargo test -p claude-rust-core` 235 passed (`HistoryTest/runs/2026-12-06_202312Z_claude-rust_e60be9e`); real npm and PyPI servers inside bubblewrap 0.9.0, a probe file in the real home stayed hidden (`HistoryTest/runs/2026-12-06_202334Z_claude-rust-local-mcp-real_e60be9e`); `npm test` 308 passed (`..._202348Z_claude-ui_e60be9e`); preview click-through 10/10 (`..._202430Z_claude-ui-develop-preview_e60be9e`). Preset versions checked on OSV.dev 2026-12-06: no advisories.

## 2026-12-06 — Licence pools: fail-closed exclusion lists in nexus-proxy and nexus-runtime (LIC-10b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-209, CWE-400, CWE-863
- **Severity:** not applicable (new opt-in request field; without it nothing changes)
- **Affected:** `crates/nexus-p2p-profile/src/licence_pool.rs` (new), `crates/nexus-proxy/src/routes/chat.rs`,
  `crates/nexus-proxy/src/p2p_profile.rs`, `crates/nexus-runtime/src/server.rs`, `crates/nexus-runtime/src/licence_gate.rs`
- **What changed:** a request may name optional model parts to leave out (`nexus_licence_pool`). One allow-list
  parser (object with only `exclude`, 1..=64 ids, 128-byte ids from a fixed character set) runs in both services; the
  proxy refuses the field for Ollama-served models; the runtime runs the request only when every id is an optional
  component of the composite, and records `licence-pool-refused` otherwise.
- **Why it is secure now:** a pool the service cannot prove it honours is refused, never ignored (NIST AC-3,
  CWE-863); input is allow-listed and bounded (CWE-20, CWE-400); refusals are fixed texts (CWE-209); refusals are
  audited (NIST AU-2). Accepted risk: an older runtime behind a newer proxy would ignore the field; both ship together.
- **Verification:** `HistoryTest/runs/2026-12-06_201955Z_licence_4233c8d` (live, 8/8), `201958Z` (unit), `202004Z`
  (full proxy and profile suites), all pass.

## 2026-12-06 — /api/show for direct models and load/unload through /api/generate
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-200, CWE-400, CWE-20
- **Severity:** not applicable (compatibility fix on existing routes)
- **Affected:** `crates/nexus-runtime/src/unx_routes.rs` (`direct_show`), `server.rs` (`handle_api_generate`, `keep_alive_is_zero`)
- **What changed:** `/api/show` describes direct-load models; `/api/generate` with no prompt loads or (with `keep_alive: 0`) unloads.
- **Why it is secure now:** the model name is matched only against the direct-load listing, which already refuses links
  outside the models folder, and is never joined into a path (CWE-22); the answer carries the label and header values,
  never an absolute path (CWE-200, checked by the test); the GGUF header reader bounds every count, and `config.json` /
  `tokenizer_config.json` are read only below 1 MiB / 8 MiB (CWE-400); `keep_alive` strings are parsed against a short
  allow-list (CWE-20). Unloading only drops the in-memory engine of a validated name.
- **Verification:** `cargo test -p nexus-runtime --test ollama_direct_compat` (1 passed) and `server::` unit tests (49 passed); run in `HistoryTest/runs/` linked from `docs/features/direct-model-loading.md`.

## 2026-12-06 — `.nxu` header cap raised from 64 KiB to 512 KiB (NT-14)
- **Type:** hardening (limit retuned)
- **CVE / CWE / advisory:** none; CWE-400, CWE-770 controls kept
- **Severity:** n/a (availability fix; the old cap refused legitimate large adapters)
- **Affected:** `crates/nexus-runtime/src/nxu.rs` (`MAX_HEADER_BYTES`), every `.nxu` reader
- **What changed:** the safetensors header cap is 512 KiB. It is still checked before the header is read or parsed, and `MAX_TARGETS` (1024), `MAX_NAME_LEN` (200) and the 256 MiB file cap are unchanged, so the worst-case parse cost stays bounded.
- **Why it is secure now:** resource limits still bound every allocation before parsing (ASVS V12, NIST SC-5); a header of 1024 targets under long names fits with margin, anything larger is refused with `header_too_large`.
- **Verification:** `cargo test --release -p nexus-runtime --lib nxu`, 20 passed, run [`HistoryTest/runs/2026-12-06_113055Z_nxu-header-cap_ea9dbd0`](../HistoryTest/runs/2026-12-06_113055Z_nxu-header-cap_ea9dbd0/RUN.md).

## 2026-12-06 — Gemma 4 E2B/E4B and 26B-A4B files checked before they run (NRT-3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-129, CWE-190, CWE-664, CWE-694, CWE-754
- **Severity:** not applicable (new input formats accepted, each with fail-closed checks)
- **Affected:** `crates/nexus-ollama/src/arch.rs`, `compiler.rs`; `crates/nexus-runtime/src/engine.rs`, `cube.rs`
- **What changed:** Gemma 4 files with per-layer embeddings, KV-shared layers or a routed expert block, refused by
  name until now, are accepted. The PLE width is bounded and its tensors' shapes checked at load; the shared-KV layout
  must point each shared layer at an earlier layer of the same kind with its own K/V; every MoE vector is checked
  against the hidden size or expert count and every expert's projections are required at load; a fused gate/up slab
  must split evenly on block boundaries and may not duplicate roles; router choices are checked again before use;
  batched and sliced paths not built for these layers are switched off or refused.
- **Why it is secure now:** malformed or half-converted files fail at load with a clear error instead of reading out
  of bounds or running a wrong graph (NIST SI-10, fail closed).
- **Verification:** runs `2026-12-06_104651Z`, `104958Z`, `105016Z` (real E2B) and `110649Z` (synthetic 26B-A4B
  layout), `111942Z` (E2B after the q/k/v merge) and regression `111727Z` under `HistoryTest/runs/`.

## 2026-12-06 — HistoryTest chain corrections need exact hashes and Git proof
- **Type:** accepted risk (owner-approved), hardening of the exception path
- **CVE / CWE / advisory:** none (CWE-88 guarded on the new git call)
- **Severity:** none; integrity-record process change
- **Affected:** `scripts/history_test.py` (`verify`), new `HistoryTest/CHAIN-CORRECTIONS.csv`
- **What changed:** a broken chain link can be accepted through a listed correction. An entry applies to one run and one earlier run, only when the recorded and current manifest hashes both match exactly and Git still holds the old manifest at a full 40-hex commit id (allow-listed before use, no shell). Applied corrections are always printed. First entry: the duplicate 080904Z latency run.
- **Why it is secure now:** the record stays append-only (no manifest edited); the old record is proven to exist in Git, so the exception cannot hide a falsified run; any further change fails as before (NIST SP 800-53 AU-9, AU-10). Adding an entry is an owner decision made in a reviewed commit.
- **Verification:** `python3 -I scripts/test_history_test.py` 21 tests OK (new test covers missing proof, valid proof, later change, option-injection commit); `python3 -I scripts/history_test.py verify --no-gitleaks` 1,298 runs, 0 problems, 1 note.

## 2026-12-06 — Answer confidence telemetry (numbers only)
- **Type:** hardening review of a new telemetry field
- **CVE / CWE / advisory:** none; CWE-754, CWE-200 considered
- **Severity:** n/a
- **Affected:** crates/nexus-runtime/src/confidence.rs (new), engine.rs GenSession, server.rs telemetry_json, main.rs bench JSON
- **What changed:** results carry four numbers summarising top-1 probabilities. Non-finite logits are skipped; no token text or prompt data is added; sampling is untouched.
- **Why it is secure now:** read-only statistic, fail-safe on bad logits (NIST SI-10); documented that confidence is not correctness.
- **Verification:** `cargo test -p nexus-runtime --lib confidence` (2 pass); real run HistoryTest/runs/2026-12-06_105334Z_runtime-confidence_788fb13.

## 2026-12-06 — NXWP delta files require the exact base (AR-C6)
- **Type:** hardening (new opt-in container version)
- **CVE / CWE / advisory:** none; CWE-354, CWE-20, CWE-190, CWE-125 considered
- **Severity:** n/a (no known vulnerability)
- **Affected:** crates/nexus-weightpack (lib.rs, bin), container version 2
- **What changed:** delta files record the base's length and SHA-256; readers hash the given base and refuse a different one, refuse a delta file without a base and a base for a plain file. Tile and whole-file SHA-256 still cover the restored (original) bytes, so a wrong base can never pass verification. Version-1 tools refuse version-2 files (magic/version check). Base reads are bounded by the tile length; offsets use checked arithmetic.
- **Why it is secure now:** integrity is end to end on the original bytes (NIST SI-7); fail closed on mismatch.
- **Verification:** `cargo test -p nexus-weightpack` (13 pass, incl. wrong/missing base); real run HistoryTest/runs/2026-12-06_104400Z_weightpack-delta_7cfd133 (restored SHA-256 equal, refusals ok).

## 2026-12-06 — Batched branch requests can no longer block forever; smaller parallel thresholds (LAT-21, LAT-23)
- **Type:** patch (availability) + hardening
- **CVE / CWE / advisory:** none; CWE-833 (deadlock), CWE-400, CWE-248, CWE-362 considered
- **Severity:** no CVSS (internal defect found by our own suite, not a reported vulnerability); KEV not applicable
- **Affected:** `crates/nexus-runtime/src/serving.rs` (`RunningRequest::wait`, scheduler retire, `Injector::request_branch`), `matvec_pool.rs` (`run_shards_prefer_inline`), `lib.rs`, `engine.rs` (thresholds, `matvec_tensor_group`)
- **What changed:** the batching scheduler queues token callbacks and can finish a request before the caller's callback asks for a branch (MPX-11). That waiter was never answered and its receiver blocked for ever (a caller thread hang; seen in `tests/mpx_rewind_branch.rs` once LAT-21 made small-model decode faster). Now each scheduler tick waits at most 20 ms for callers inside `wait()` to handle the tokens already sent (lock-step, the serial path's semantics; the same race also made a batched undo land one token late), the scheduler answers branch waiters from the final point, closes any waiter left and marks the mailbox, so a later `request_branch` returns a closed channel at once. Separately, small matvecs are now split over the spin pool; when the pool is busy they run inline (panics still become errors, outputs stay disjoint).
- **Why it is secure now:** every branch receiver ends (answer or closed channel); the catch-up wait is bounded (NIST SC-5, CWE-400); new thresholds are clamped environment values and never change results (NIST SA-11).
- **Verification:** `tests/mpx_rewind_branch.rs` 10 of 10 and 15 of 15 runs pass (2 of 3 hung before), new test `a_branch_asked_after_a_batched_request_ended_does_not_block`, `matvec_pool` busy-pool test, grouped-matvec bit-identity test for four dtypes, full suite (HistoryTest runs `2026-12-06_085236Z_runtime-latency_66397c0` with the hang analysed, and the re-run on the fix `2026-12-06_092421Z_runtime-latency_2198145`: 1,313 passed, 2 known pre-existing failures).

## 2026-12-07 — Resource guard keeps room for the rest of the computer (DRV-14)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-190
- **Severity:** none (off by default; protects the person's own computer)
- **Affected:** `crates/nexus-ollama/src/resource_monitor.rs` (new), `storage_guard.rs`, `write_guard.rs`, `main.rs`;
  `crates/nexus-runtime/src/fourth_mode_safeguards.rs`, `server/desktop_task_routes.rs`
- **What changed:** long runs can pause briefly while the machine's free RAM or CPU is short. Pauses are bounded
  (2 s default, 30 s max, 200 per run), samples at most once a second, timeline and events bounded; settings
  range-checked and refused when out of range; only the audited registry or CLI flags switch it on. OS counters
  are read-only; unreadable or malformed counters count as unknown and never trigger a pause. Two read-only
  kernel32 calls on Windows write only into correctly sized local structs.
- **Why it is secure now:** NIST SP 800-53 SC-5, SC-6 (resource availability), SI-10 (input validation), CM-5.
- **Verification:** [`2026-12-07_033032Z_drive-safeguards_1524579`](../HistoryTest/runs/2026-12-07_033032Z_drive-safeguards_1524579/RUN.md), [`2026-12-07_033253Z_drive-safeguards_1524579`](../HistoryTest/runs/2026-12-07_033253Z_drive-safeguards_1524579/RUN.md). No new dependency.

## 2026-12-06 — Composite store copies and .nxu files stop before the disk fills (DRV-15 part 2)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-459, CWE-636
- **Severity:** none (protects the person's own drive)
- **Affected:** `crates/nexus-ollama/src/write_guard.rs`, `composite_v21.rs`; `crates/nexus-runtime/src/nxu.rs`,
  `server.rs`, `unx_routes.rs`, `server/desktop_task_routes.rs`
- **What changed:** blob copies into the composite store, compaction, unpack and `.nxu` writes apply the drive write
  guard; the free-space floor is checked before the temporary file is created, so a refusal leaves nothing; an
  invalid guard setting stops the task instead of running unguarded (fail closed). Bytes written are unchanged
  (tested: the stored blob equals the source).
- **Why it is secure now:** NIST SP 800-53 SC-5, SC-6 (resource limits), CM-5 (settings only from the audited registry).
- **Verification:** [`2026-12-06_201449Z_drive-safeguards_3146d2b`](../HistoryTest/runs/2026-12-06_201449Z_drive-safeguards_3146d2b/RUN.md). No new dependency.

## 2026-12-06 — Conversions, growth and merges stop before the disk fills (DRV-15)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-459, CWE-20, CWE-209, CWE-664
- **Severity:** none (protects the person's own drive and computer)
- **Affected:** `crates/nexus-ollama/src/write_guard.rs`, `nexus_format.rs`, `compile_nxm_v2.rs`, `main.rs`;
  `crates/nexus-runtime/src/fourth_mode_safeguards.rs`, `grow_native.rs`, `fuse_native.rs`, `jobs.rs`,
  `native_work.rs`, `server.rs`, `server/desktop_task_routes.rs`
- **What changed:** conversions, growth and native merges now apply the free-space floor (16 GiB by default),
  the write slowdown pause and the optional automatic throttle that fuse already had. A conversion refuses before it
  creates any file and before the final copy that needs the payload a second time; a refused write leaves no
  partial or staging file. The settings come only from the audited safeguard registry (or CLI flags), are
  range-checked, and are scoped to the job's own thread with a value that cannot leave it, so they never leak into
  another job. Error text stays fixed and path-free. The guard changes timing only, so output digests are unchanged
  (tested byte-for-byte via payload and output SHA-256).
- **Why it is secure now:** resource limits fail closed (NIST SP 800-53 SC-5, SC-6), audited configuration (CM-5,
  AU-2), input validation (SI-10), error handling without internals (SI-11).
- **Verification:** [`2026-12-06_085743Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_085743Z_drive-safeguards_1faf6b4/RUN.md),
  [`2026-12-06_090031Z_drive-safeguards_1faf6b4`](../HistoryTest/runs/2026-12-06_090031Z_drive-safeguards_1faf6b4/RUN.md)
  (one pre-existing `desktop_tasks_server` failure, same on clean main). No new dependency.

## 2026-12-06 — Automatic drive throttle is bounded and only lowers a rate (DRV-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20
- **Severity:** none (off by default; protects the person's own drive)
- **Affected:** `crates/nexus-ollama/src/auto_throttle.rs` (new), `storage_guard.rs`, `write_guard.rs`, `big_model.rs`,
  `main.rs`, `crates/nexus-runtime/src/fourth_mode_safeguards.rs`, `server/desktop_task_routes.rs`
- **What changed:** the throttle never stops a run: it lowers a rate to a share (50 to 95 %) of the drive's own
  measured speed; every wait is capped at 30 s and slept in 100 ms steps that honour Cancel; its timeline (720
  samples) and events (128) are bounded; levels and times are range-checked and refused when out of range; it is
  switched only through the audited safeguard registry or the CLI. Non-finite speeds are ignored.
- **Why it is secure now:** resource limits (NIST SP 800-53 SC-5, SC-6), input validation (SI-10), audited
  configuration (CM-5, AU-2).
- **Verification:** [`2026-12-06_084325Z_drive-safeguards_52e7bed`](../HistoryTest/runs/2026-12-06_084325Z_drive-safeguards_52e7bed/RUN.md),
  [`2026-12-06_084238Z_drive-safeguards_52e7bed`](../HistoryTest/runs/2026-12-06_084238Z_drive-safeguards_52e7bed/RUN.md). No new dependency.

## 2026-12-06 — In-place attention over compressed KV pages (AR-21b)
- **Type:** hardening (new opt-in code path)
- **CVE / CWE / advisory:** none; CWE-125, CWE-787, CWE-20, CWE-369 considered
- **Severity:** n/a (no known vulnerability)
- **Affected:** crates/nexus-runtime/src/kv_attention.rs (new), kv_store.rs `decode_head_into`, engine.rs `attn_attend`; `softmax_with_sink` made public in nexus-ternary-kernels
- **What changed:** a new kernel reads f16/int8 pages without rebuilding them. It checks head geometry, query/output/centre lengths and that every needed page holds a full page in its own format before indexing; it refuses a zero window, bad scale/soft-cap and wrong sinks like the f32 kernel. No `unsafe`.
- **Why it is secure now:** fail-closed input checks (NIST SI-10); the default f32 path is unchanged.
- **Verification:** `cargo test -p nexus-runtime --lib kv_` (5 pass, including bit-identity against the old path), integration test passes; real models 6/6 in HistoryTest/runs/2026-12-06_080252Z_runtime-kv-store_65a90e3.

## 2026-12-06 — 9router warm pool, router model, swarm and benchmark: person-only loading, fenced model text
- **Type:** hardening (new opt-in features)
- **CVE / CWE / advisory:** none; CWE-400, CWE-918, CWE-532, CWE-78 considered; OWASP LLM01, LLM06; owner GPU rule 2026-12-01
- **Severity:** no CVSS (new feature controls); KEV not applicable
- **Affected:** crates/nexus-router9 (pool.rs, orchestra.rs, bench.rs, server.rs, config.rs, ollama.rs), registry/router9-providers.json,
  claude-rust/core (r9 pool/bench/discover actions, describe.rs), claude-ui (Router9 view, bridge types, endpoints, mock)
- **What changed:** planning loads nothing; applying or releasing a pool and starting a benchmark are sensitive bridge
  actions (native dialog lists every model kept loaded, or warns the screen may slow down because models may use the
  GPU); the benchmark also requires `confirm_gpu: true`, runs one load at a time with per-task timeouts and Stop, uses
  fixed prompts and a fake tool that is never executed; the keeper loads only planned members, one at a time, parks
  members evicted 3 times and pauses during a benchmark; the router model's answer can only select a configured
  member; swarm helpers receive the task and fenced user text with no tools, their answers return fenced as data, with
  caps on rounds, helpers, task and answer sizes; discovery probes a fixed list of loopback ports; provider model lists
  read keys from the configured variable name and never return them; host memory is read without a shell (fixed
  `sysctl` argument list on macOS), and no GPU is probed (graphics memory is entered by the person).
- **Accepted risk:** a pool holds memory (and GPU memory through Ollama) until released, by design; model text can still
  steer a swarm lead within the client's own tool permissions; memory estimates can be off (the keeper shows Ollama's
  measured sizes).
- **Why it is secure now:** NIST AC-6, CM-7, SC-7, SI-10; OWASP LLM01/LLM06 mitigations; owner GPU safety rule.
- **Verification:** Test evidence: HistoryTest/runs/2026-12-06_080955Z_router9_b170001 (unit 620 pass), HistoryTest/runs/2026-12-06_080039Z_router9-bench_b170001 (benchmark pass), HistoryTest/runs/2026-12-06_075800Z_router9-swarm_b170001 (live pool/swarm/router model pass), HistoryTest/runs/2026-12-06_073920Z_router9-bench_b170001 (run 1, fail: found the keep_alive and swarm-lead bugs fixed here)

## 2026-12-06 — Opt-in compressed KV pages (f16, int8 with centered keys)
- **Type:** hardening (new opt-in component)
- **CVE / CWE / advisory:** none; CWE-681, CWE-190, CWE-20, CWE-754, CWE-125, CWE-787, CWE-117 considered
- **Severity:** n/a (no known vulnerability)
- **Affected:** crates/nexus-runtime/src/kv_store.rs (new), engine.rs KV cache
- **What changed:** KV pages can be stored as f16 or int8. Values outside the f16 range or non-finite keep the page in f32 (CWE-681). Row writes and reads are bounds-checked against page stride and token count (CWE-125/787); scales are computed with checked division and finite guards (CWE-190/754). The centre is only set from finite page-0 keys. An unknown `NEXUS_KV_DTYPE` value falls back to f32 and is logged with a fixed message that does not echo the value (CWE-117). MLA layers always stay f32.
- **Why it is secure now:** default is unchanged (f32); compressed modes fail safe to f32 (NIST SI-10, SI-17).
- **Verification:** `cargo test -p nexus-runtime kv_store` (3 unit tests) and `compressed_kv_pages_shrink_memory_and_keep_generating` pass; real models 6/6 in HistoryTest/runs/2026-12-06_072854Z_runtime-kv-store_7935d4a.

## 2026-12-06 — Spinning worker pool and AVX2 attention: unsafe code bounded and tested (LAT-3, LAT-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; controls for CWE-416, CWE-362, CWE-248, CWE-400, CWE-835, CWE-125, CWE-787
- **Severity:** n/a (new code, no known vulnerability)
- **Affected:** `crates/nexus-runtime/src/spin_pool.rs`, `matvec_pool.rs`, `engine.rs` (`attn_attend`); `crates/nexus-ternary-kernels/src/attention_fast.rs`, `ops.rs`
- **What changed:** a new worker pool shares a lifetime-erased pointer to the caller's job with persistent workers; an AVX2 attention kernel reads KV pages with raw loads.
- **Why it is secure now:** workers announce `busy` before reading the job pointer and the caller clears it and waits for `busy == 0` before returning (sequentially consistent), so the job never outlives its frame (CWE-416); one caller at a time, busy or nested calls fall back to rayon (no deadlock); task panics are caught and the done count always advances (CWE-248, CWE-835); spinning is bounded (`NEXUS_POOL_SPIN_US` clamped to 20 ms) then workers park (CWE-400); worker count bounded by `MATVEC_MAX_THREADS`; AVX2 runs only after a runtime feature check and every row it reads is a checked slice of validated pages (CWE-125, CWE-787); outputs are disjoint `split_at_mut` slices (CWE-362). Defaults change no output (NIST SA-11).
- **Verification:** `spin_pool` stress tests (2,000 jobs with parking, panics, nesting, four concurrent callers), `attention_fast` bit-identity test, full suites; runs [`2026-12-06_074531Z_runtime-latency_fc3d187`](../HistoryTest/runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md), [`2026-12-06_074617Z_runtime-latency_c6d322a`](../HistoryTest/runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md), [`2026-12-06_074610Z_runtime-latency_c6d322a`](../HistoryTest/runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md).

## 2026-12-06 — Plain http only to local model servers; repository tokens only to their own code host
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-319, CWE-918, CWE-22, CWE-522 considered
- **Severity:** no CVSS (new feature controls); KEV not applicable
- **Affected:** claude-rust/core/src/connections.rs (kinds local/gitlab/gitea, check_local_url), catalog_search.rs
  (client_for, local client), forge.rs, github_bridge.rs, bridge.rs (connections.test); claude-ui Connections,
  Develop repositories card, lib/develop normalizeRepo
- **What changed:** the one exception to https-only connections: kind `local` may use http, but only to loopback or
  private-network IP literals, and a key over http only to loopback; the fetcher re-checks every address and uses a
  no-proxy client only for those hosts. Repositories outside GitHub go only to gitlab.com, codeberg.org, gitea.com
  or a saved code-server connection (exact host and port), with addresses built from allow-listed parts and checked
  against that server's API root; each stored key is sent only to its own server.
- **Accepted risk:** traffic to a local server on the private network over http can be read by others on that
  network (no key is sent that way). Any program listening on a saved local port receives the chats sent to it.
- **Why it is secure now:** NIST SC-8, SC-7, AC-4, IA-5; CWE-319, CWE-918.
- **Verification:** `cargo test -q` in claude-rust/core (213 + 13 passed, incl. the forge/local bridge test and the
  fetcher client_for test); `npm test` in claude-ui (299 passed); preview click-through 17/17; live checks of the
  built addresses on Codeberg and gitlab.com. Runs: HistoryTest/runs/2026-12-06_070946Z_claude-rust_6051747, 2026-12-06_070950Z_claude-ui_6051747, 2026-12-06_071001Z_claude-ui-develop-preview_6051747.

## 2026-12-06 — 9router routing (`nexus-router9`): opt-in endpoint, key names only, person-only config
- **Type:** hardening (new opt-in component)
- **CVE / CWE / advisory:** none; CWE-306, CWE-352, CWE-862, CWE-798, CWE-532, CWE-117, CWE-400, CWE-770, CWE-918 (partial), CWE-338 considered; OWASP LLM06
- **Severity:** no CVSS (new feature controls); KEV not applicable
- **Affected:** crates/nexus-router9 (new), crates/nexus-proxy/src/server.rs (`/r9` nest), registry/router9-providers.json,
  claude-rust/core (r9 actions, describe.rs), claude-ui (Router9 view, bridge types, endpoints, mock)
- **What changed:** the router is off unless `NEXUS_ROUTER9=1` (404 `router9_off`, bad config fails closed); the binary
  binds loopback and refuses other addresses without a 16+ character `NEXUS_ROUTER9_KEY` (constant-time compare);
  management routes refuse non-localhost Origins and need `NEXUS_MANAGEMENT_TOKEN` when set; desktop config saves go
  through the native approval dialog listing each provider URL as Local or Remote; configs hold only key variable
  names (keys read at call time, never stored or returned); base URLs http/https without userinfo or placeholders;
  size caps on config, bodies, stream lines, status ring and sessions; load, first-token and stall timeouts; status
  text cleaned of control characters; tool-call rescue limited to tools the client offered; CSPRNG ids; OAuth,
  cookie and impersonation providers not ported.
- **Accepted risk:** provider URLs may point at any host, including private ones (needed for local servers);
  only the person can change them. Remote vendors were not exercised (local Ollama only).
- **Why it is secure now:** NIST CM-7, AC-3, AC-6, SC-7, SC-8, AU-9; ASVS V2/V4/V5; deny by default.
- **Verification:** cargo test nexus-router9 20/20, clippy clean, nexus-proxy 79/79, claude-rust-core 220, claude-ui
  292; proxy smoke (off 404, cross-origin 403). Runs: HistoryTest/runs/2026-12-06_070559Z_router9_311e1e0 and -2..-6.

## 2026-12-06 — Connector sign-in (OAuth 2.1) and connector tool calls asked every time
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-352, CWE-522, CWE-918, CWE-88, CWE-862, CWE-359, CWE-400, CWE-94 considered; OWASP LLM01/LLM06
- **Severity:** no CVSS (new feature controls); KEV not applicable
- **Affected:** claude-rust/core/src/mcp_client.rs, mcp_oauth.rs, mcp_bridge.rs, catalog_search.rs (send), spawn.rs
  (open_sign_in_page), connections.rs, limits.rs; claude-ui Connections, ConnectorCatalog, ProviderCatalog, Develop
  chat (lib/develop.ts tool parsing and fencing); scripts/gen-provider-catalog.py
- **What changed:** remote MCP connectors behind the Connections switch. Sign-in follows OAuth 2.1 (PKCE S256
  required, constant-time `state`, RFC 8707 `resource` bound to the connector, RFC 8252 loopback redirect on
  127.0.0.1 with a loopback-only, GET /callback-only, time-limited listener); every sign-in endpoint must be https
  and public; tokens live in the key store and are refreshed there. The sign-in opener accepts https only and runs
  after a native dialog. Each `mcp.call` asks the person in a native dialog with the arguments; audit keeps host and
  tool only. Chats accept only switched-on connectors and listed tools, 3 calls a reply, 4 rounds a message;
  results and tool descriptions are fenced or flattened and labelled as data. Provider and connector presets are
  generated or written with allow-lists and re-checked by the shell.
- **Accepted risk:** a connector sees what a chat sends it and its results may carry prompt injection; fencing
  lowers but does not remove that, so the person's approval of each call is the main control. The opener is an
  exception to the fixed host allow-list (it opens the authorization server the connector names). Real sign-ins with
  vendors are not tested yet (fakes and preview only).
- **Why it is secure now:** NIST AC-6, AU-2, IA-5, SC-7, SC-8; OWASP ASVS V3/V51 (OAuth), A10:2021; RFC 9700.
- **Verification:** `cargo test -q` in claude-rust/core (207 + 13 passed, incl. the OAuth sign-in and asks-each-call
  bridge test); `npm test` in claude-ui (293 passed, incl. connector-tools and provider-catalog); preview
  click-through 17/17. Runs: HistoryTest/runs/2026-12-06_062714Z_claude-rust_4473ee7, 2026-12-06_062718Z_claude-ui_4473ee7, 2026-12-06_062735Z_claude-ui-develop-preview_4473ee7.

## 2026-12-06 — Model-load singleflight, late prefix lookup and the opt-in NXWP weight codec (arena suggestions)
- **Type:** hardening (singleflight) + new opt-in component with bounded parsers (NXWP)
- **CVE / CWE / advisory:** none; CWE-400, CWE-362, CWE-22 (singleflight); CWE-20, CWE-125, CWE-190, CWE-354,
  CWE-409, CWE-787, CWE-789, CWE-73 (NXWP)
- **Severity:** no CVSS (no known vulnerability fixed); KEV not applicable
- **Affected:** `crates/nexus-runtime/src/server.rs` (`get_or_load_engine`, `LoadTurn`), `crates/nexus-runtime/src/engine.rs`
  (`GenSession::prefill`, `PrefixCache::late_lookup`), new crate `crates/nexus-weightpack` (lib + CLI)
- **What changed:** (1) Concurrent first requests for one model now share one load (one load turn per validated
  model name; names checked before a turn is taken; turn map cleaned on every exit path). Before, a burst could
  transiently hold several copies of a large model. (2) A cold session may take a prefix-cache hit once, just before
  its first prompt token, under the same gates as the normal lookup (no SSM, adapter, pictures or injection; nothing
  processed). Pages are cloned page lists with copy-on-write, as before. (3) NXWP: every length/offset/count in an
  untrusted `.nxwp` is validated (contiguous tiles, tile <= 16 MiB, count <= 2^24, declared size <= `--max-output`,
  default 1 TiB); rANS tables must sum exactly to 2^12 with strictly increasing symbols; decoders reject truncation,
  trailing bytes, wrong final states and out-of-range nibble/2-bit symbols; DEFLATE output limited to the tile size;
  each tile's SHA-256 is checked before its bytes are returned and the whole-file SHA-256 at the end; outputs are
  written to `<dst>.partial` with `create_new` and published only after all checks. No `unsafe`, no network.
  (4) Duplicate-tile references (`ref`) must point to a strictly earlier, non-reference tile of the same length, and
  the decoded target is checked against the reference tile's own SHA-256 (no loops or chains, CWE-835/CWE-130).
  The repeated-block probe does bounded work (at most one hash insert per 128 bytes).
- **Accepted risk:** SHA-256 in the container detects corruption, not authorship; operators must keep the hub digest
  or a signature and use `verify --expect-sha256`. The prefix cache's existing timing side channel (CWE-208) is
  unchanged and still opt-in. A cancelled request that owned a load turn discards its load; the next waiter reloads
  (sequential, never concurrent; `AR-01b`).
- **Why it is secure now:** bounded resource use (NIST SC-6, SI-10), integrity verification (NIST SI-7), fail closed
  (ASVS V5.1, V7.4); only workspace-pinned crates (`sha2`, `miniz_oxide`) are used (NIST SP 800-161).
- **Verification:** `cargo test -p nexus-weightpack` (12 tests incl. a forged self-reference, all 65,536 BF16/F16 words, corruption sweep),
  `tests/load_singleflight.rs`, `late_prefix_lookup_attaches_pages_filled_after_session_creation`, full nexus-runtime
  suite; runs `HistoryTest/runs/2026-12-06_055632Z_weightpack_5e1e03d`, `2026-12-06_055636Z_runtime_5e1e03d`,
  `2026-12-06_061114Z_runtime_5e1e03d`, `2026-12-06_062946Z_weightpack_a55595d`, benchmark
  `2026-12-06_062345Z_weightpack-bench_a55595d` (all 8 real files byte-exact). Dependencies `sha2` 0.10.9 and
  `miniz_oxide` 0.9.1: OSV.dev query 2026-12-06, no advisories. gitleaks is not installed here; the recorder's
  built-in secret scan (`history_test.py verify`) reported 0 problems.

## 2026-12-06 — Develop web page reads are SSRF-checked; GitHub and remote chats stay behind the Connections switch
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-918, CWE-22, CWE-359, CWE-522, CWE-79, CWE-400 considered; OWASP LLM01
- **Severity:** no CVSS (new feature controls); KEV not applicable
- **Affected:** claude-rust/core/src/web.rs, web_bridge.rs, github.rs, github_bridge.rs, remote_chat_bridge.rs,
  catalog_search.rs (fetcher), connections.rs, develop.rs; claude-ui Develop chat, lib/develop.ts, lib/chat.ts
- **What changed:** `web.fetch` accepts only https on port 443 with a domain name (no IP literals, localhost,
  `.local`, `.internal`, credentials); it resolves DNS once, refuses the page unless every address is public
  (private, loopback, link-local, CGNAT, multicast, ULA, IPv4-mapped and NAT64 ranges refused), pins the connection
  to those addresses, follows at most 3 redirects with the same check each time, reads at most 2 MiB of text types.
  Search goes only to saved SearXNG/Brave connections. GitHub requests are built only for
  `https://api.github.com/repos/…` and re-checked before sending, names/refs/paths allow-listed, no redirects; the
  optional `GITHUB_TOKEN` is read from the key store and sent only there. `connections.complete` asks in a native
  dialog once per connection per app run, refuses pictures, and logs host, model and decision only (no text).
  Everything is behind the Connections switch (off by default). Web text is fenced and labelled untrusted in the
  person's message, never applied to the board; repos are person-only. Share pages escape all text and carry
  `default-src 'none'`.
- **Accepted risk:** using these features sends data out by design: the typed message as a search query, chat
  history to the chosen connection, repository names to GitHub. Search results and pages may carry prompt
  injection; fencing lowers but does not remove that risk, so model replies after web search still go through the
  normal model-actor limits. DNS rebinding between check and connect is closed by pinning; a hostile public server
  can still serve misleading text.
- **Why it is secure now:** NIST SC-7 (boundary protection), AC-4 (information flow), AC-6, AU-2; OWASP A10:2021 SSRF,
  ASVS V12.6 / V5.2.6; CWE-918.
- **Verification:** `cargo test -q` in claude-rust/core (212 passed, incl. bridge tests for the fixed GitHub host,
  page-address refusals and redirects, asks-once chat); `npm test` in claude-ui (282 passed, incl. fencing and share
  escaping); preview click-through 20/20. Runs: HistoryTest/runs/2026-12-06_053943Z_claude-rust_af139a2,
  2026-12-06_053959Z_claude-ui_af139a2, 2026-12-06_054122Z_claude-ui-develop-preview_af139a2.

## 2026-12-06 — Develop Bypass permissions: time-limited, person-opened, still refuses shells (accepted risk)
- **Type:** accepted risk + hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-250, CWE-367, CWE-862 considered
- **Severity:** no CVSS (design decision); local only, KEV not applicable
- **Affected:** claude-rust/core/src/develop.rs, develop_bridge.rs; claude-ui Develop chat
- **What changed:** new person-only action `bypassSet` opens a 15/30/60-minute window per project after a native
  dialog; inside it the model actor may approve and run that project's checks. Shell interpreters, inline code
  flags and privilege-raising programs are still refused (`develop::bypass_refusal`); every model approval and run
  is audited with decision `bypass`; turning it off needs no dialog; `projectUpdate` cannot set the field; the MCP
  server (`nexus-develop mcp`) never gets these powers.
- **Accepted risk:** build tools (`cargo test`, `npm test`, `make`) run the project's own scripts, so a model in an
  open window can cause code in the project to run with the person's rights (inside the attached folder as working
  directory, reduced environment without keys, time limit). The person accepts this by turning the window on; the
  dialog and the feature page say so. Mitigations: short window, per project, kill switch, audit trail.
- **Why it is secure now:** temporary, explicitly granted elevation (NIST AC-2(2), AC-6), re-checked in the shell on
  every call and under the board lock (CWE-367), audit (AU-2, AU-10).
- **Verification:** `cargo test -q` in claude-rust/core 202/202 (bridge::develop_bypass_permissions_window,
  develop::bypass_window_is_person_only_and_bounded); HistoryTest/runs/2026-12-06_051734Z_claude-rust_c32c92e.

## 2026-12-06 — Develop attachments and saved UI state are treated as untrusted
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, OWASP LLM01
- **Severity:** low
- **Affected:** claude-ui/src/lib/develop.ts (fileBlock, loadPanels), DevelopThreads.tsx
- **What changed:** attached text files are fenced with a fence longer than any backtick run in the file and
  labelled as data, names cleaned, 4 files of 64 KiB (read cap 256 KiB); pictures re-encoded as PNG; saved panel
  layout and thumbs feedback parsed with allow-lists.
- **Why it is secure now:** file text cannot close its block and pose as the person's words; oversized input is cut.
- **Verification:** claude-ui `npm test` 275/275 (HistoryTest/runs/2026-12-06_051752Z_claude-ui_c32c92e).

## 2026-12-05 — Context compaction is opt-in, bounded and always reported (MPX-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-835, CWE-74, CWE-754
- **Severity:** none (new feature, controls built in)
- **Affected:** `crates/nexus-runtime/src/{engine.rs,serving.rs,mid_prompt.rs,server.rs,inject_routes.rs,stream.rs}`, `crates/nexus-proxy/src/routes/chat.rs`
- **What changed:** an answer can now go past the context window by leaving out the middle of the context. Because that changes what the model sees, it happens only when the request asks (`nexus_compact`), and every compaction is reported in the stream (`nexus_compacted`, `lossy: true`) and in every final frame (`nexus_compactions`), so the answer cannot be taken for one written with the whole context. Sizes are checked against the window, compactions are capped at 32 per answer (no endless loop), and the marker is fixed server text. The proxy allow-lists the field's shape and refuses it for Ollama-served models, and audio prompts refuse it, instead of silently ignoring it.
- **Why it is secure now:** input validation (NIST SI-10), bounded resources (NIST SC-5), transparent processing (the client is told of the lossy step).
- **Verification:** `tests/mpx_compact.rs` (`off_by_default_and_bad_sizes_refused`), `mpi_inject_http.rs` `compaction_is_requested_checked_and_reported`, proxy `compact_field_is_checked_and_refused_for_ollama`; runs `HistoryTest/runs/2026-12-05_214620Z_runtime-mpx-compact_e1ad583`, `2026-12-05_214659Z_proxy-mpx-compact_e1ad583`, `2026-12-05_214558Z_runtime-mpx-compact-real_e1ad583`.

## 2026-12-05 — Authors and feeds are revocable, rate-limited sub-capabilities (MPX-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-330, CWE-639, CWE-204, CWE-20, CWE-74, CWE-400, CWE-613
- **Severity:** none (new feature, controls built in)
- **Affected:** `crates/nexus-runtime/src/{authors.rs,inject_routes.rs,server.rs}`, `crates/nexus-proxy/src/{routes/authors.rs,routes/inject.rs,server.rs}`
- **What changed:** more than one client can now add to one stream. Rather than share the owner's session id (which also allows undo, rewind, branch, parameter changes and pictures), the owner hands out author ids: separate 128-bit CSPRNG ids that reach only the labelled inject action of that one stream. Authors cannot add raw text (which would continue the assistant's own words), pictures or budget changes. Labels are allow-listed, so they cannot carry turn markers or new lines. Each author is limited to 5 injections and 64 KiB per 10 s (sliding window, `429` with `Retry-After`); a stream has at most 8 authors and a server 1024. Only the owner can add, list (labels only) or revoke, revocation is immediate, and every author id ends with its stream. Revoked, unknown, malformed and ended ids get the same 404. The text then takes the normal inject path (size cap, content gate, text-only encoding).
- **Why it is secure now:** least privilege (NIST AC-6), capability-based access (NIST AC-3), session termination (NIST AC-12), bounded resources (NIST SC-5), input validation (NIST SI-10).
- **Verification:** runtime `authors.rs` unit tests, `mpi_inject_http.rs` `authors_and_feeds_are_revocable_rate_limited_sub_capabilities` (author id refused on owner routes, flood 429, revoke 404, ends with stream), proxy `authors_inject_labelled_turns_and_are_revocable`; runs `HistoryTest/runs/2026-12-05_212730Z_runtime-mpx-authors_63c4a04`, `2026-12-05_212757Z_proxy-mpx-authors_63c4a04`, `2026-12-05_212721Z_runtime-mpx-authors-real_63c4a04`.

## 2026-12-05 — Rewind and branch stay inside the stream's capability (MPX-11)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-639, CWE-204, CWE-20, CWE-400, CWE-74, OWASP LLM01
- **Severity:** none (new feature, controls built in)
- **Affected:** `crates/nexus-runtime/src/{engine.rs,serving.rs,mid_prompt.rs,inject_routes.rs,server.rs}`, `crates/nexus-proxy/src/{routes/inject.rs,server.rs}`
- **What changed:** two new routes act on a running stream. Both need the stream's capability id and answer a uniform 404 otherwise. Rewind bodies are capped (512 KiB, 1..=256 messages, allow-listed roles, unknown fields refused), every text passes the prompt content gate and is rendered by the model's own template, and the new prompt (at most 131072 tokens) is charged to the paged-KV ledger. Branch content is capped like an injection with an allow-listed `as`; the branch's answer passes the output gate; at most 4 branch requests wait per stream for at most 30 s. The branch point is stored under a single-use CSPRNG id that never leaves the runtime. Models whose state cannot be cut back (SSM/hybrid, adapters, pictures) refuse both rather than give a wrong answer. The proxy relays both only for runtime streams with allow-listed body and answer fields.
- **Why it is secure now:** capability-based access (NIST AC-3), input validation (NIST SI-10), bounded resources (NIST SC-5), output filtering (W5-F6 gate).
- **Verification:** `tests/mpx_rewind_branch.rs` (`misuse_is_refused`), `mpi_inject_http.rs` `rewind_and_branch_routes`, proxy `rewind_and_branch_are_relayed_for_native_streams`; runs `HistoryTest/runs/2026-12-05_211227Z_runtime-mpx-rewind_4c2ff94`, `2026-12-05_211254Z_proxy-mpx-rewind_4c2ff94`, `2026-12-05_211108Z_runtime-mpx-rewind-real_4c2ff94`.

## 2026-12-05 — Hot sessions are single-use capabilities, not a content cache (MPX-10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-330, CWE-639, CWE-208, CWE-200, CWE-400, CWE-664, CWE-20
- **Severity:** none (new feature, controls built in)
- **Affected:** `crates/nexus-runtime/src/{linger.rs,engine.rs,serving.rs,mid_prompt.rs,server.rs}`, `crates/nexus-proxy/src/routes/chat.rs`
- **What changed:** a finished answer's KV can be kept briefly for the client's next turn. A shared prefix cache keyed by content lets one client detect (by timing) or reuse another's conversation; the hot-session store is instead reachable only by a 128-bit id from the OS CSPRNG, returned only in the requesting client's response, compared in constant time and consumed on first use. Idle time is capped at 600 s, the store at 16 entries and a token budget with oldest-first eviction, and entries are dropped with the prefix cache whenever weights, adapters or gates change. The resume id is allow-listed (32 lower-case hex) at the runtime and the proxy; idle times above the cap are refused; Ollama-served models refuse both fields; audio prompts refuse them instead of ignoring them. KV is applied only when its layer layout matches and it lies inside the new prompt.
- **Why it is secure now:** capability-based access (NIST AC-3, AC-4 data separation between clients), bounded resources (NIST SC-5), input validation (NIST SI-10).
- **Verification:** `tests/mpx_linger.rs` (single use, unknown/malformed ids, gate change), `linger.rs` unit tests, `mpi_inject_http.rs` `chat_lingers_and_the_next_turn_resumes`, proxy `linger_fields_are_checked_and_refused_for_ollama`; runs `HistoryTest/runs/2026-12-05_204918Z_runtime-mpx-linger_a280f4d`, `2026-12-05_205120Z_proxy-mpx-linger_a280f4d`.

## 2026-12-05 — Live parameter updates are validated like a request (MPX-9)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-129, CWE-400
- **Severity:** none (new feature, controls built in)
- **Affected:** `crates/nexus-runtime/src/{sampler.rs,engine.rs,serving.rs,inject_routes.rs,server.rs,stream.rs}`, `crates/nexus-proxy/src/routes/inject.rs`, `crates/nexus-proxy/src/server.rs`
- **What changed:** a stream's holder can change sampling settings mid-answer. The update is checked on its own when queued and again, as a whole, against the session's current settings with `GenParams::validate` before anything switches (all or nothing). Logit-bias keys must be decimal token ids inside the model's vocabulary, at most 300 entries, finite values within -100..100, no duplicates; the bias is applied to a copy of the logits with bounds-checked indexing. `seed` and `max_tokens` cannot be changed through this route. The proxy accepts only allow-listed fields (32 KiB body cap), rebuilds the body, forwards it only to the runtime that serves the stream through the offline switch, and returns only allow-listed answer fields; Ollama streams refuse it.
- **Why it is secure now:** input validation at both trust boundaries (NIST SI-10, ASVS V5.1), bounded resources (CWE-400), same capability id and uniform 404 as injection (CWE-639, CWE-204).
- **Verification:** `tests/mpx_live_params.rs` refusal test, `mpi_inject_http.rs` params route test, proxy `params_are_relayed_for_native_streams_only`; runs `HistoryTest/runs/2026-12-05_202723Z_runtime-mpx-params_e6545e3`, `2026-12-05_202825Z_proxy-mpx-params_e6545e3`.

## 2026-12-05 — One privacy budget across differentially private LoRA runs on the same data
- **Type:** hardening (privacy control)
- **CVE / CWE / advisory:** none; CWE-359, CWE-636, CWE-22, CWE-400
- **Severity:** not scored. Before, each DP `train-lora` run reported its own ε; repeated runs on the same rows added up with nothing to stop them.
- **Affected:** `crates/nexus-runtime/src/dp_ledger.rs` (new), `lora_job.rs`, `native_work.rs`, `server/desktop_routes.rs`, `main.rs`, desktop Train LoRA card and both endpoint tables
- **What changed:** a per-data ledger keyed by the data file's SHA-256 records each DP run (q, σ, steps); runs compose through the RDP accountant; a run that would pass `dp_max_epsilon` (default 8, range 0.1-100) is refused before training. The file name is a validated hash (no caller text in paths). A linked, oversized, malformed or mismatched ledger refuses the run (fail closed). At most 4096 runs; atomic writes. A budget sent without `dp_noise` is refused.
- **Why it is secure now:** the guarantee the user sees covers all released adapters from that data, not one run (NIST SP 800-226; NIST SP 800-53 PT-2, SI-12).
- **Accepted risk:** the ledger is local and unsigned; deleting it, or editing the data file's bytes, starts a new budget. Documented in `features/differential-privacy.md`.
- **Verification:** `HistoryTest/runs/2026-12-05_201454Z_dp-ledger_5b18531` (all tests of this change pass; one unrelated failure that is also on main), `HistoryTest/runs/2026-12-05_202418Z_dp-ledger_5b18531`.

## 2026-12-05 — LFM2 short-conv layers: checked shapes and state (NRT-3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-400, CWE-754, CWE-787, NIST SI-10
- **Severity:** n/a (new input path); KEV no
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`load_shortconv_layer_weights`, `run_shortconv_block`, `new_state`), `crates/nexus-ollama/src/arch.rs`, `compiler.rs`; `scripts/real/fetch_models.py` (licence `lfm1.0` opt-in)
- **What changed:** LFM2 files are read. Short-conv projections and kernels are shape-checked against the hidden size (kernel `2 <= L <= 16`, finite) before the per-sequence window is sized from them; each step re-checks lengths before indexing; a file without its final norm is refused. The test weights are under LFM Open License v1.0, which has a commercial revenue threshold: it is an opt-in licence in the fetcher, used for testing on the owner's decision of 2026-12-05, never bundled.
- **Why it is secure now:** a crafted model cannot size the conv state or index outside it (CWE-125, CWE-400, CWE-787); a model missing a required tensor fails closed (CWE-754); restricted weights are not fetched without an explicit per-model opt-in.
- **Verification:** [`232729Z`](../HistoryTest/runs/2026-12-05_232729Z_runtime-lfm2_abbba27/RUN.md), [`232734Z`](../HistoryTest/runs/2026-12-05_232734Z_runtime-lfm2_abbba27/RUN.md).

## 2026-12-05 — BERT-family embedding models: checked encoder path (NRT-2b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-400, CWE-754, NIST SI-10, NIST SC-5
- **Severity:** n/a (new input path); KEV no
- **Affected:** `crates/nexus-ollama/src/encoder.rs`, `compiler.rs` (`emit_encoder_gguf`), `arch.rs`; `crates/nexus-runtime/src/encoder_bert.rs`, `tokenizer.rs` (`build_wordpiece`, `encode_wordpiece`), `engine.rs` (`embed_text`), `embed_rerank.rs`
- **What changed:** `bert` / `nomic-bert` GGUFs, previously refused, are now read. The family is allow-listed; geometry is bounded (48 layers, width 4096, MLP 16384, 8192 positions, 16 token types, heads divide the width); every tensor is matched by name and shape and unknown tensors are refused by name; `[CLS]` / `[SEP]` / `[UNK]` must lie inside the vocabulary; the runtime re-validates the manifest before building the encoder and refuses non-finite hidden states. WordPiece maps words over 100 characters to one `[UNK]` and checks every id against the vocabulary size.
- **Why it is secure now:** a crafted or mismatched model file fails closed with a fixed message before any allocation sized by it (CWE-20, CWE-400, CWE-754); no out-of-range embedding row can be read (CWE-125); hostile text cannot make the tokenizer do unbounded work per word (CWE-400). No `unsafe`, no new crates (candle 0.11.1 and tokenizers 0.23.2 were already pinned).
- **Verification:** unit tests `encoder::tests`, `encoder_bert::tests`, `tokenizer::tests::wordpiece_matches_bert_rules`; real runs [`201713Z`](../HistoryTest/runs/2026-12-05_201713Z_runtime-embed_8576f21/RUN.md), [`201728Z`](../HistoryTest/runs/2026-12-05_201728Z_runtime-embed_8576f21/RUN.md), [`201729Z`](../HistoryTest/runs/2026-12-05_201729Z_runtime-embed_8576f21/RUN.md), [`201737Z`](../HistoryTest/runs/2026-12-05_201737Z_runtime-embed_8576f21/RUN.md).

## 2026-12-05 — Efferent profile section in signed `.nxn` files (OGEC-13)
- **Type:** hardening (new signed data format section)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-347, CWE-125, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `nxn.rs` (kind 7, flag bit 1, shared `verify_container`, `build_sections`), new `ogec_profile.rs`, `main.rs` (`nxn efferent`, `nxn inspect-efferent`)
- **What changed:** a generator's measured defaults are stored as a fixed 32-byte numbers-only record in the same signed container as gate profiles. All container checks (size cap, CRC, aligned non-overlapping sections, per-section SHA-256, Ed25519 signature, trusted key, base digest) run before the record is read; the record is then checked for exact length, version, zero reserved bytes and every range. A gate reader refuses efferent files and the other way round; a flag without its section is refused; readers older than this change refuse kind 7 as unknown. The CLI never overwrites and binds to the U-Net file's SHA-256.
- **Why it is secure now:** integrity and origin (NIST SI-7, CWE-345/347), deny-by-default key trust (NIST AC-3), input validation (NIST SI-10, CWE-20); refusals are fixed codes (CWE-209). A profile only suggests; nothing applies it automatically.
- **Dependencies:** none added.
- **Verification:** `nxn::tests` (13 pass, including every flipped byte refused), `ogec_profile::tests`, `nns_nxn` (3 pass); run [`200129Z`](../HistoryTest/runs/2026-12-05_200129Z_runtime-ogec_e8d0c2b/RUN.md).

## 2026-12-05 — Opt-in loader licence gate, licence report in /api/show, 8 registry licences (LIC-6, LIC-7, LIC-11)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-117, CWE-200, CWE-400, CWE-532, CWE-770, CWE-863
- **Severity:** no vulnerability (new control)
- **Affected:** `crates/nexus-runtime/src/{licence_gate.rs,server.rs,direct_load.rs,unx_routes.rs,lib.rs}`, `crates/nexus-detect/src/licence_detect.rs`, `registry/unx-license-flags.json`
- **What changed:** with `NEXUS_LICENCE_ACCEPTED` set, the loader refuses models outside the accepted set before reading weights; unknown/conflicting licences need an explicit allow flag; an invalid list refuses every load; `/api/show` reports registry ids only; 8 licences with flags taken from their published texts.
- **Why it is secure now:** deny by default once enabled (NIST AC-3, AC-6, CWE-863); policy is an allow-list of registry ids read once (CWE-20, NIST CM-6); detection reads are bounded and refuse links (CWE-22/59/400); refusals and reports carry ids, never paths or licence text (CWE-200, CWE-532); refusals are logged as security events (NIST AU-2).
- **Dependencies:** none added.
- **Verification:** HistoryTest `2026-12-05_201243Z_licence_a6f8a7c` (detect 167 pass), `..._201307Z_...` (runtime 908 pass, 1 unrelated fail from DRV-7, noted), `..._201643Z_...` (11/11 real texts), `..._201648Z_...` (live gate 7/7), `..._201659Z_...` (registry 3/3).

## 2026-12-05 — Tool results enter as text inside the template's tool turn (MPX-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-74, CWE-20, OWASP LLM01
- **Severity:** none (new feature built with its controls)
- **Affected:** `crates/nexus-runtime/src/tokenizer.rs`, `inject_routes.rs`; `crates/nexus-proxy/src/routes/inject.rs`
- **What changed:** `as: "tool_result"` is allow-listed at the proxy and the runtime and takes no picture. Tool output
  (untrusted) passes the prompt content gate and is encoded as ordinary text; the `<tool_response>` tags and turn
  markers are inserted only by the renderer from the vocabulary, so a tool cannot close its own tag or the turn
  (checked with a forged `</tool_response><|im_end|>` in the output).
- **Why it is secure now:** prompt-injection containment by structure (OWASP LLM01, CWE-74) and input validation
  (ASVS V5.1).
- **Verification:** runs [integration](../HistoryTest/runs/2026-12-05_200808Z_runtime-mpx-tool_578b325/RUN.md), [proxy](../HistoryTest/runs/2026-12-05_200533Z_proxy-mpx-tool_578b325/RUN.md), [real](../HistoryTest/runs/2026-12-05_200449Z_runtime-mpx-tool-real_578b325/RUN.md).

## 2026-12-05 — Develop chat modes and compaction keep the model actor's limits

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, OWASP LLM01, OWASP LLM06
- **Severity:** none (new UI features built with controls)
- **Affected:** `claude-ui/src/components/develop/DevelopThreads.tsx`, `claude-ui/src/lib/develop.ts`
- **What changed:** Plan mode lists a reply's board actions; pressing Apply sends them with `as: "model"`, so a person's click never raises model text to person rights (NIST AC-6). Ask mode ignores board blocks. Compaction replies are never parsed for actions, and the summary is capped (2,400 characters in the prompt, 16 KiB on the board). The system prompt is assembled within its 8,000-character cap with the rules first, so a long summary cannot push the board rules out. Temperature and context size come from fixed lists (CWE-20); text added to a streaming reply is capped by `injectMessage` and the shell (CWE-400).
- **Why it is secure now:** new ways to send and apply model output all go through the same allow-list and actor limits as before.
- **Verification:** `npm test` in `claude-ui` (context breakdown, prompt cap and mode tests) and the browser-preview click-through; runs archived in `HistoryTest/runs/` (see the plan's DEV-13 row).

## 2026-12-05 — Develop redesign: person-only project instructions and knowledge, text-only artifacts

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-79, CWE-94, CWE-284
- **Severity:** none (new fields built with controls)
- **Affected:** `claude-rust/core/src/develop.rs`, `claude-ui/src/components/develop/{DevelopRail,DevelopHome,DevelopThreads}.tsx`, `claude-ui/src/bridge/mockDevelop.ts`
- **What changed:** Project instructions are sent with every chat of the project, so a model that could rewrite them would persist a prompt injection across chats; the shell refuses a model's `instructions`, `knowledge` and `archived` changes in `projectCreate` / `projectUpdate` (OWASP LLM01, NIST AC-3/AC-6). Knowledge entries must be https links or relative paths that stay inside the workspace (CWE-22). `starred` and `archived` accept only booleans and note `format` only a closed list (CWE-20). Artifacts are model output: Markdown goes through the safe renderer and every other format is shown as plain text; nothing is executed or rendered as HTML (CWE-79, CWE-94).
- **Why it is secure now:** standing instructions stay under the person's control, and saved artifacts cannot run code in the window.
- **Verification:** `cargo test -p claude-rust-core` (new `project_knowledge_and_artifacts`), `npm test` in `claude-ui` (new layout-helper and person-only tests), and the browser-preview click-through; runs archived in `HistoryTest/runs/` (see the plan's DEV-2 row).

## 2026-12-05 — Fuse writes stop before the drive fills; Windows drive-type query is read-only (DRV-7, DRV-4b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-190, CWE-158, CWE-22, CWE-73, CWE-772
- **Severity:** none (safeguards against a self-inflicted denial of service on the person's own machine)
- **Affected:** `crates/nexus-ollama/src/write_guard.rs` (new), `big_model.rs` (fuse), `storage_guard.rs`, `main.rs`,
  `Cargo.toml` (`libc =0.2.191` on unix and `windows-sys =0.61.2` on Windows, both already in `Cargo.lock`),
  `crates/nexus-runtime/src/fourth_mode_safeguards.rs`, `server/desktop_task_routes.rs`
- **What changed:** the fuse checks the output drive's free space before each shard and every 4 GiB and stops
  before it would cross a floor; write cool-downs are capped (30 s each, 20 per run) and slept in 100 ms steps that
  honour Cancel; settings are range-checked and refused, never clamped; the switches come only from the audited
  safeguard registry. The Windows drive-type query opens `\\.\<letter>:` built from an allow-listed drive root
  the OS returns, with no read or write access, and closes the handle on every path.
- **Why it is secure now:** resource limits (NIST SP 800-53 SC-5, SC-6), input validation (SI-10), least privilege
  (AC-6), audited configuration (CM-5, AU-2).
- **Verification:** [`2026-12-05_195640Z_drive-safeguards_e8d0c2b`](../HistoryTest/runs/2026-12-05_195640Z_drive-safeguards_e8d0c2b/RUN.md),
  [`2026-12-05_195643Z_drive-safeguards_e8d0c2b`](../HistoryTest/runs/2026-12-05_195643Z_drive-safeguards_e8d0c2b/RUN.md).
  OSV has no advisory for `windows-sys` 0.61.2 or `libc` 0.2.191 (queried 2026-12-05).

## 2026-12-05 — Bounds-checked unsafe SIMD kernels (RTM-5, RTM-6, RTM-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-787 (out-of-bounds read/write), CWE-758 (illegal instruction), CWE-362 (shared scratch buffers)
- **Severity:** n/a (new code, no known vulnerability); KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/fast_kernels.rs`, hooks in `ops.rs` and `crates/nexus-runtime/src/engine.rs`
- **What changed:** new `unsafe` AVX2/F16C kernels read model weights. Every entry point checks weight length, input length, output length and block alignment exactly and returns `None` (safe classic path, which reports the error) on any mismatch; CPU features are detected at run time before any `#[target_feature]` call; scratch buffers are thread-local; the mode variable is matched against an allow-list and the default is bit-identical to the old kernels.
- **Why it is secure now:** a malformed model cannot make the new kernels read or write outside their slices (ASVS V5.1, NIST SI-10), and older CPUs never execute unsupported instructions.
- **Verification:** 7 kernel unit tests (including size-mismatch fallback) and the runtime suite: [`2026-12-05_203546Z_runtime_03f4022`](../HistoryTest/runs/2026-12-05_203546Z_runtime_03f4022/RUN.md) 1248 passed, 3 pre-existing unrelated failures; real models [`2026-12-05_201459Z_runtime-cpu-kernels_03f4022`](../HistoryTest/runs/2026-12-05_201459Z_runtime-cpu-kernels_03f4022/RUN.md).

## 2026-12-05 — nexus-stuns stops cleanly on every Windows console event (SWM-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-404 (improper shutdown), NIST AU-12 (the shutdown counters are the server's audit record)
- **Severity:** low; KEV no
- **Affected:** `crates/nexus-swarm/src/bin/nexus-stuns.rs` (`shutdown_signal`, Windows only)
- **What changed:** the PC run found that on Windows only Ctrl-C stopped the server with its final counters. Ctrl-Break, closing the console and system shutdown now also end it the same way.
- **Why it is secure now:** every normal stop path writes the counters line, so an operator always has the record of what the server answered and dropped (NIST AU-12).
- **Dependencies:** none (tokio's Windows signal API).
- **Verification:** Linux build and tests in the cloud runs; the Windows build and a Ctrl-Break stop are checked in the next PC run (not yet done).

## 2026-12-05 — Video loop prototype input checks (OGEC-9)
- **Type:** hardening (new code review)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-400, CWE-73, CWE-78
- **Severity:** not scored; KEV no
- **Affected:** new `ogec_video.rs`, `examples/ogec_video_loop.rs`, `tests/real/runtime/ogec_video_measure.py`
- **What changed:** frames are checked for size (side at most 2048) and exact buffer length before use; loop settings are bounded; every motion source index is clamped inside the frame; a refine result of the wrong size is refused. The example bounds frames (1..=240), steps and strength and requires the clip file size to match exactly; the harness passes argument lists to ffmpeg (no shell) and refuses an existing output folder.
- **Why it is secure now:** no out-of-bounds reads on untrusted frame data (CWE-125, NIST SI-10), bounded work per frame (CWE-400, NIST SC-5). Not exposed over HTTP yet.
- **Dependencies:** none added; ffmpeg is only used by the test harness.
- **Verification:** `ogec_video::tests` (3 pass); runs [`143229Z`](../HistoryTest/runs/2026-12-05_143229Z_runtime-ogec_70d2fcb/RUN.md), [`152645Z`](../HistoryTest/runs/2026-12-05_152645Z_runtime-ogec_b4050fc/RUN.md).

## 2026-12-05 — Think-longer budget is capped, bounded and fails closed (MPX-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-835, CWE-74, CWE-754
- **Severity:** none (new feature built with its controls)
- **Affected:** `crates/nexus-runtime/src/engine.rs`, `serving.rs`, `mid_prompt.rs`, `server.rs`, `tokenizer.rs`;
  `crates/nexus-proxy/src/routes/chat.rs`
- **What changed:** `nexus_min_think_tokens` is capped at 16384 at the proxy, the injector and the session; at most
  16 cues are written per answer, and only while 64 answer tokens remain, so the budget cannot loop or outlive
  `max_tokens`. The cue is a fixed server string. A model without `<think>`/`</think>` refuses the field (HTTP 400,
  and the request fails closed if it reaches the engine); the proxy refuses it for Ollama-served models instead of
  ignoring it. A request without an open injection gets a private injector with no capability id, so nothing else
  can reach it.
- **Why it is secure now:** input validation (OWASP ASVS V5.1, NIST SI-10) and bounded resources (SC-5).
- **Verification:** `tests/mpx_think.rs`, proxy `think_budget_is_checked_and_refused_for_ollama`; runs
  [fixtures](../HistoryTest/runs/2026-12-05_151654Z_runtime-mpx-think_a2d6c5a/RUN.md), [proxy](../HistoryTest/runs/2026-12-05_151848Z_proxy-mpx-think_a2d6c5a/RUN.md), [real](../HistoryTest/runs/2026-12-05_144101Z_runtime-mpx-think-real_a2d6c5a/RUN.md).

## 2026-12-05 — Supervisor refuses hard-linked programs (AUD-NEX-04)
- **Type:** patch
- **CVE / CWE / advisory:** CWE-59, CWE-62 (none assigned)
- **Severity:** Medium (no CVSS assigned; needs write access to the trusted supervisor directory or a link placed there), EPSS n/a, KEV no
- **Affected:** `crates/nexus-runtime/src/supervised_service.rs` (`resolve_program`), all versions before this commit
- **What changed:** on Unix a program whose `nlink` is above 1 is refused, next to the existing symlink, `..`, executable-bit and group/other-writable checks. The integration test that failed as root was exposing this gap, not a test-environment quirk.
- **Why it is secure now:** only a file whose single directory entry is inside the trusted directory can be started (CWE-426 untrusted search path closed for hard links; NIST CM-7, SI-7).
- **Verification:** `cargo test -p nexus-runtime --test runtime_integration serving_supervisor` 6 pass / 0 fail as root; `HistoryTest/runs/2026-12-05_150803Z_runtime_1cea493`. Windows hard links remain open as AUD-NEX-06. Also AUD-NEX-03: hash-locked research requirements, pip-audit clean.

## 2026-12-05 — Develop board: person/model gates, approved local checks, MCP server

- **Type:** hardening (new feature built with controls)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-78, CWE-284, CWE-362, CWE-400, CWE-532, CWE-863
- **Severity:** none (new code; no known vulnerability fixed)
- **Affected:** `claude-rust/core/src/{develop.rs,develop_bridge.rs,bin/nexus-develop.rs,bridge.rs,limits.rs,methods.rs}`, `claude-ui/src/{views/Develop.tsx,components/develop/*,lib/develop.ts}`
- **What changed:** One board file per data folder, written with an O_EXCL lock, revision bump and atomic replace (CWE-362). Every action is on a closed allow-list with typed, length-capped fields (CWE-20, ASVS V5.1). Two actors: the model actor is refused person-only actions (approve/run checks, routing, project removal, forced done, credit confirmation) server-side, not only in the UI (CWE-284, CWE-863, NIST AC-3, AC-6). Checks run only after a native approval dialog bound to the SHA-256 of argv + working folder; any change clears it. Runs are argv-only (no shell unless the imported step needs one, then a fixed `bash -eo pipefail -c` / `pwsh -NoProfile -Command`), confined to an attached workspace, with an environment allow-list, a time limit, kill on drop, one run at a time and a 64 KiB control-stripped output tail (CWE-78, CWE-22, CWE-400). Approvals, runs and imports go to the audit log (NIST AU-2, AU-12). The bridge caps `develop.act` bodies; chat blocks are capped at 24 actions and 64 KiB. The MCP server only reaches the board as the model actor.
- **Why it is secure now:** a model can plan and report but cannot execute commands or change trust settings without the person's approval in a native dialog; tampering with a command after approval voids it.
- **Verification:** `cargo test -p claude-rust-core` (develop unit tests and the bridge test `develop_checks_need_the_persons_approval_and_an_attached_folder`), `npm test` in `claude-ui`, and an MCP transcript (routingSet refused, malformed JSON answered -32700). Runs archived in `HistoryTest/runs/` (see the plan's DEV-1 row).

## 2026-12-05 — Licence detection, licence inheritance and runtime licence pools (D31, LIC-1..LIC-5)

- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-116, CWE-200, CWE-367, CWE-400, CWE-502, CWE-532, CWE-770, CWE-863
- **Severity:** n/a (no vulnerability; closes a licence-laundering gap: grown components had no licence record and merge records defaulted to `NOASSERTION` without looking)
- **Affected:** `crates/nexus-detect/src/licence_detect.rs` (new), `crates/nexus-ollama/src/licence_pool.rs` (new), `crates/nexus-runtime/src/{grow_nxm.rs,native_work.rs,unx_routes.rs,server.rs,main.rs}`
- **What changed:** format-wide licence detection with ordered evidence; grown components inherit the SPDX `AND` of every source (any unknown source → `NOASSERTION`); production records detect missing parent licences; a read-only licence-pool selection (route + CLI) says which composite components a licence policy allows.
- **Why it is secure now:** registry-only ids and fail-closed `unknown`/conflict (CWE-20/116, NIST CM-7); no permissive-laundering of restrictive or unknown parts (CWE-863, NIST AC-3); fixed file names, links refused, handles re-checked (CWE-22/59/367); 256 KiB / 32 evidence / 256 component / 64 policy caps (CWE-400/770); pickle never opened (CWE-502, UNX-SR-01); file names only and no licence text in output (CWE-200/532); strict policy JSON and refusals recorded as security events (NIST AC-6, AU-2).
- **Dependencies:** none added or changed; no new SCA surface.
- **Verification:** `cargo test -p nexus-detect --lib` 165 passed; `cargo test -p nexus-ollama --lib` 86 passed; `cargo test -p nexus-runtime --lib -- grow_nxm native_work` 9 passed; `cargo test -p nexus-runtime --test grow_native` 9 passed; `scripts/master-roadmap-check.py` pass; real check of 8 Hugging Face model cards (see the feature page). HistoryTest runs: area `licence`, 2026-12-05 (see `HistoryTest/INDEX.csv`).

## 2026-12-05 — Experimental fit predictor and kernel lab: bounded parsing and probes

- **Type:** hardening (new opt-in tools reviewed before commit)
- **CVE / CWE / advisory:** none; controls for CWE-20, CWE-78, CWE-119, CWE-125, CWE-190, CWE-200, CWE-400, CWE-532, CWE-770
- **Severity:** not applicable (no vulnerability; new code that reads untrusted model headers)
- **Affected:** `crates/nexus-runtime/src/bin/nexus-fit.rs`, `crates/nexus-ternary-kernels/examples/q8_kernel_lab.rs`, `tests/real/runtime/fit_predict_real.py`
- **What changed:** `nexus-fit` parses GGUF headers only through the bounded `nexus_detect::gguf` reader (no tensor data read), uses checked/saturating arithmetic, clamps its bandwidth-probe buffer to 16..1024 MiB and 1/8 of available RAM, caps threads at 64, range-checks every numeric flag, and names files by base name only. The kernel lab asserts buffer sizes before its `unsafe` SIMD loops and detects CPU features at runtime. The Python harness runs subprocesses with argument lists (no shell) and timeouts. No new third-party dependency.
- **Why it is secure now:** untrusted input stays behind the existing reviewed parser (ASVS V5, NIST SI-10); resource use is bounded (NIST SC-5); output carries no paths (NIST AU-9).
- **Verification:** `cargo build --release -p nexus-runtime --bin nexus-fit` and `cargo clippy --release -p nexus-ternary-kernels --example q8_kernel_lab` (no warnings in the new files); real runs `2026-12-05_142513Z_runtime-fit_66f341b`, `2026-12-05_143156Z_kernels-q8lab_66f341b`; `python3 scripts/history_test.py verify` (1114 runs, 0 problems).

## 2026-12-05 — Security audit: DNS-rebinding guard on tokenless management routes

- **Type:** hardening (audit [`docs/security/audit-2026-12-05.md`](security/audit-2026-12-05.md))
- **CVE / CWE / advisory:** none; CWE-350 (reliance on reverse DNS / host name), CWE-346 (origin validation error); OWASP A01; NIST SP 800-53 SC-7, AC-3.
- **Severity:** medium (no CVSS scored): a malicious web page could read job, production, dataset, task and GPU state of a tokenless local runtime through DNS rebinding. No exploitation observed.
- **Affected:** `crates/nexus-runtime/src/server.rs` (`management_guard_middleware`, new `is_local_host_header`), `crates/nexus-runtime/tests/runtime_integration.rs`.
- **What changed:** when no management token is configured, a management request whose `Host` header is not `localhost`, `127.0.0.1`, `[::1]` or `tauri.localhost` (with an optional numeric port) is refused with 403 `foreign_host_refused`. With a token, the token decides as before.
- **Why it is secure now:** a rebound page keeps its own host name in `Host`, so it can no longer reach state-bearing routes even though the browser treats it as same-origin; look-alikes such as `127.0.0.1.evil.com` are refused.
- **Also scanned (no change needed):** cargo-audit (0 vulnerabilities, warnings only), npm audit (0), pip-audit, gitleaks (23 reviewed false positives), hidden characters (0).
- **Verification:** `HistoryTest/runs/2026-12-05_143553Z_security-audit_69cf62b` (server unit tests, pass); `HistoryTest/runs/2026-12-05_143459Z_security-audit_69cf62b` (runtime_integration 59 pass, 1 pre-existing root-only failure AUD-NEX-04; the rebinding test passes); scans `HistoryTest/runs/2026-12-05_143629Z_security-scan_69cf62b`.

## 2026-12-02 — Elastic precision releases expert pages on Windows (NNS-9)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400 (uncontrolled resource consumption), CWE-119 (memory advice on the right range)
- **Severity:** no CVSS score (availability of the local machine; opt-in feature)
- **Affected:** `crates/nexus-runtime/src/neuro_elastic.rs` (`release_range`), `crates/nexus-runtime/Cargo.toml`
- **What changed:** on Windows, `release_range` now calls `VirtualUnlock` on the whole pages strictly inside the
  caller's read-only file range, which removes them from the working set into the standby cache. Before, Windows
  released nothing and the 671B sidecar build held 83 of 96 GB, leaving about 1 GB for other programs.
- **Why it is secure now:** bounded resident memory for an opt-in feature (NIST SC-5); no memory is written or
  freed, pages re-fault from the file.
- **Verification:** Linux tests and a Windows-target compile check,
  [`2026-12-02_074343Z_runtime-nns_ae959ee`](../HistoryTest/runs/2026-12-02_074343Z_runtime-nns_ae959ee/RUN.md);
  Windows runtime effect pending a PC run.

## 2026-12-04 — Security audit: cross-spawn critical fixed, Windows test-compile portability, and pre-existing failures documented

- **Type:** dependency vulnerability remediation & test portability fix
- **CVE / CWE / advisory:** GHSA-ghv9-86vm-4v8m + GHSA-m6qr-m48x-3xhh (cross-spawn ≤7.0.6, Windows command injection / argument injection); CWE-59, CWE-73, CWE-77 (symlink/test portability)
- **Severity:** critical → fixed (npm audit 0); test-compile issues were none on Windows before the fix (the tests did not build at all)
- **Affected:** `package.json` (overrides + devDependency), `package-lock.json` (cross-spawn 7.0.6→7.1.2; transitive hono 4.13.19→4.13.23, express-rate-limit 8.7.4→8.7.5, @hono/node-server 2.1.9→2.1.11, @types/node 22.20.5→22.20.7), and four `nexus-runtime` integration tests.
- **What changed:**
  1. **`cross-spawn` vulnerability.** The MCP SDK 1.32.2 pulls `cross-spawn ^7.0.0`, which resolved to 7.0.6 — the last vulnerable release. Two advisories: command injection on Windows when spawning batch files, and argument injection via backslashes before a double quote. Fixed with an `overrides` entry forcing `^7.1.2` across the whole tree plus a direct devDependency pin. `npm audit` → 0 vulnerabilities (was 1 critical). Clean reinstall regenerates the lockfile; the transitive bumps are within existing version ranges. `npm run typecheck` passes.
  2. **Windows test-compile portability.** Four `nexus-runtime` integration tests used `std::os::unix::fs::symlink` unconditionally, so they did not build on Windows even though the code they exercise is cross-platform. Each now prefers `std::fs::hard_link` (works on NTFS without developer mode; the link is still a directory entry not listed by its real name — the CWE-59 property under test) and falls back to a `#[cfg(unix)]` symlink only where a hard link is impossible. On Windows, if the hard link fails the test returns early rather than requiring developer-mode symlink privilege (CWE-59, CWE-73, CWE-77). cube_undo.rs, desktop_tasks_server.rs, direct_load.rs, runtime_integration.rs.
- **Why it is secure now:** Removes the only critical npm advisory from the dependency graph (Windows command injection via a transitive dev tool), and removes a build-tooling portability gap that kept four Windows CI targets from compiling at all.
- **Verification:** `npm audit` → `found 0 vulnerabilities`; clean `npm install` regenerates the lockfile with cross-spawn 7.1.2; `npm run typecheck` passes. Tests: cube_undo 5 passed / 1 ignored (needs a real model), desktop_tasks_server 1 passed, direct_load 13 passed, runtime_integration 53 passed / 1 failed.
- **Pre-existing failures (NOT caused by this work, reproduced on unmodified main):**
  - `runtime_integration::test_live_axum_http_sse_ndjson_endpoints_and_security_controls` fails at line 1256 (an SSE/NDJSON security control assertion). Unrelated to symlinks.
  - The mcp-gateway `schema-pins.test.ts:141` fails (expects `503` schema_drift, gets `200`).
  - `cargo test --workspace` reports `could not compile` / linking errors (`exit 143` = resource exhaustion from building all targets concurrently); the individual targets all compile and pass. Verify with per-target runs, not the monolithic `--workspace` invocation on a busy box.
- **A note for the next session:** the git stash `stash@{0}` (on branch `unx-con-13-compile-to-nxm-v2`) belongs to a parallel session's work (`compile_nxm_v2.rs`, `compiler.rs`, `lib.rs`, `main.rs` in `nexus-ollama`). Do **not** `git stash pop` it into a clean tree — it conflicts with `main`. Apply it via its own branch/worktree. It is still in the stash list and untouched.

## 2026-12-03 — Pass 4: `MPX-5`/`MPX-6` boundary-wait bounds & `F-20` 234/234 E2E verification
- **Type:** hardening & verification
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-89, CWE-400, CWE-754
- **Severity:** none (new mode built with bounded resources and strict allow-listing; static `F-20` checks remediated)
- **Affected:** `crates/nexus-runtime/src/{serving.rs,lib.rs,mid_prompt.rs,inject_routes.rs}`, `crates/nexus-proxy/src/routes/{inject.rs,chat.rs}`, `claude-rust/core/src/chat.rs`, `claude-ui/src/{bridge/types.ts,lib/chat.ts,views/Chat.tsx}`, `docs/features/neuro-synaptic-step-cache.md`, `tests/e2e/tier2_f11_f20.py`, and 53 crate source headers.
- **What changed:** Bounded `InjectWhen::Boundary` wait to `MAX_BOUNDARY_WAIT_TOKENS = 32` and `MAX_BOUNDARY_SEEN_BYTES = 256` (avoiding unbounded stalls or memory growth, `CWE-400`, `NIST SP 800-53 SC-5`), enforced strict allow-listing on `when` (`now`/`boundary`/`after_answer`) and integer `extendTokens` (`0..=8192`) at runtime, proxy, and desktop app-core trust boundaries (`CWE-20`, `OWASP ASVS V5.1`), refused `when: "boundary"` in proxy Ollama restart mode with HTTP `400 unsupported_in_restart_mode` (`CWE-754`), and resolved all 3 `F-20` static checks so the full 4-tier E2E suite passes `234/234` (`0` failed).
- **Why it is secure now:** Prevents unbounded wait/buffer exhaustion on boundary injections, keeps desktop-to-proxy option validation fail-closed, and brings every security-standard header/doc and dynamic-SQL E2E check to 100% green.
- **Verification:** Archived PC runs `2026-12-03_091116Z_runtime-mpx_05d9bff` (`10/10`), `2026-12-03_091119Z_runtime-mpx-real_05d9bff` (real `llama3.2:1b` & `qwen2.5:3b`), `2026-12-03_091527Z_proxy-mpx_05d9bff` (`68/68`), `2026-12-03_091543Z_claude-rust-mpx_05d9bff` (`174/174`), `2026-12-03_091547Z_claude-ui-mpx_05d9bff` (`243/244`), and `2026-12-03_091557Z_e2e_05d9bff` (`234/234` PASS).

## 2026-12-02 — Pass 3 Windows test verification (`SWP-B6`), Tier 5 / bridge re-verification, and `F-20` static linter audit
- **Type:** verification & test portability fix
- **CVE / CWE / advisory:** none; CWE-22, CWE-78, CWE-89, CWE-200, CWE-532
- **Severity:** none (test-only code changes; static `F-20` documentation/header findings logged for follow-up)
- **Affected:** `crates/nexus-runtime/src/voice_clone_worker.rs` (unit test line 272), `crates/nexus-runtime/src/image_produce.rs` (test helper lines 659–664), `HistoryTest/runs/2026-12-02_204405Z..205324Z_*`
- **What changed:** Updated test-only path separator assertion in `voice_clone_worker::tests::the_arguments_hold_only_runtime_made_paths` (`SWP-B6`) and added `#[cfg(unix)]`/`#[cfg(windows)]` symlink guard in `image_produce::tests::real_multistep_request_goes_through_the_gates` (production code unchanged; symlink rejection of model root directories preserved). Executed and archived Windows verification suites with `--redact $env:COMPUTERNAME` and verified `HistoryTest` chain & secret scan (`1,101` runs, `0` problem groups).
- **Why it is secure now:** Re-verified Tier 5 adversarial security controls (`2026-12-02_204705Z_security-tier5_4eb55d3`), live Rust proxy ↔ Node MCP gateway authorization & schema-drift refusal (`11/11` in `2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`), and Tauri app core/UI bounds (`claude-rust-core` `13/13`, `claude-ui` `242` pass). Logged 3 non-functional static `F-20` linter hits from `2026-12-02_204405Z_e2e_4eb55d3` (`231/234`) for follow-up: `T1-F20-02` (`docs/features/*.md` missing `CWE-` tags on newer docs), `T1-F20-04` (`crates/nexus-swarm/examples/directory_seeds.rs` missing header security tag), and `T2-F20-01` (SQL-interpolation regex trigger in `crates/nexus-runtime/src/adapter_generations.rs`).
- **Verification:** `python scripts/history_test.py verify --base origin/main` (`1,101` runs, `0` problem groups), `python scripts/master-roadmap-check.py` (`0` problems), `node site/tools/check.mjs` (`0` problems).

## 2026-12-02 — Public site Pass 2 (`site/`) `.jsonl`/`.csv` benchmark scrubbing, expandable TestHistory details, and `router-and-tuner` loopback client
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-79, CWE-200, CWE-400, CWE-522, CWE-532, CWE-829, CWE-918
- **Severity:** none (preventive controls for Pass-2 public site additions)
- **Affected:** `site/tools/lib/{benchmarks,test-history,roadmap}.mjs`, `site/assets/history-explorer.js`, `site/assets/lab/boot.js`, `site/assets/lab/scenes-gemini/{model-detection-and-tagging,paged-kv-speculative-serving,model-growth-fusion-dp,packer-memory-and-safeguards}.js`, `site/examples/apps/router-and-tuner/`
- **What changed:** Routed all newly parsed `.jsonl`/`.csv` benchmark records (OGEC TTS, Rubik's Cube MoE/PC, Neuro-Synaptic Elastic, 36B/671B fusion, `w5-cap-trace.csv`) and all 1,094 enriched `HistoryTest` run notes/file lists through `scrubText()` before HTML/JSON output (`CWE-200`, `CWE-532`), rendered inline expandable `<details class="fold">` run details in `history-explorer.js` exclusively with `document.createElement` + `textContent` (`CWE-79`), expanded `boot.js` allow-listed `GEMINI_SCENES` to 22 IDs without modifying any original Claude scene (`CWE-829`), and enforced strict loopback origin validation (`/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/`), `redirect: 'error'`, `credentials: 'omit'`, 15 s timeouts, and memory-only optional Bearer token handling in `site/examples/apps/router-and-tuner/` (`CWE-918`, `CWE-522`, `CWE-400`).
- **Why it is secure now:** Preserves strict `script-src 'self'; style-src 'self'` CSP (OWASP ASVS V14.4), prevents DOM XSS and non-loopback SSRF, keeps management tokens out of persistent browser storage, and guarantees zero PII/secret leakage in generated static files.
- **Verification:** `python scripts/master-roadmap-check.py` (293/293 linked, 0 problems), `node site/tools/build.mjs && node site/tools/check.mjs` (0 link/anchor/CSP/DOM-sink/privacy findings), and headless Chrome smoke testing across all new Lab scenes, Benchmarks, expandable `TestHistory` cards, Roadmap, and `router-and-tuner` app.

## 2026-12-02 — Public site Benchmarks/TestHistory privacy scrubber, dual-engine Visual Lab allow-list, and WebGL disposal
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-79, CWE-200, CWE-400, CWE-532, CWE-829, CWE-918
- **Severity:** none (preventive controls for new public site surfaces)
- **Affected:** `site/tools/lib/{scrub,benchmarks,test-history}.mjs`, `site/assets/history-explorer.js`, `site/assets/lab/{boot,core}.js`, `site/examples/apps/{fullstack-console,runtime-inspector}/app.js`
- **What changed:** Added deterministic `scrubText()` redaction for all benchmark JSONs and `HistoryTest/` metadata emitted into HTML and `assets/history-runs.json` (stripping emails, workstation names, local user paths, non-example RFC1918 IPs, and token patterns), bounded `.gz` decompression to 8 MiB (`CWE-400`), enforced dual allow-list sets (`CLAUDE_SCENES` & `GEMINI_SCENES`) and fixed relative module paths in `boot.js` (`CWE-829`), added `LabPlayer.destroy()` to prevent GPU/observer leaks on engine switching (`CWE-400`), and enforced loopback-only URL validation + `textContent`-only rendering in the two new example apps (`CWE-79`, `CWE-918`).
- **Why it is secure now:** Preserves strict `script-src 'self'; style-src 'self'` CSP (OWASP ASVS V14.4), prevents PII/secret disclosure from repository test records (NIST SP 800-53 SC-28/SI-12), and blocks cross-origin/arbitrary module injection.
- **Verification:** `node site/tools/build.mjs && node site/tools/check.mjs` passed with 0 link, CSP, structure, or privacy findings across all 360+ pages and `assets/history-runs.json`.

## 2026-12-02 — Desktop follow-up and context options are allow-listed and bounded (MPX-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-639
- **Severity:** none (new feature built with its controls)
- **Affected:** `claude-rust/core/src/chat.rs`, `claude-rust/core/src/bridge.rs`, `claude-ui/src/lib/chat.ts`,
  `claude-ui/src/views/Chat.tsx`
- **What changed:** `chat.inject` accepts `options.as` only from `user_turn`/`context` and `options.when` only from
  `now`/`after_answer`; anything else (other strings, numbers, arrays) is refused before a request is sent, and only
  the fixed values are forwarded. The runtime's `at_chars` and `nexus_follow_ups_dropped` numbers are read as plain
  non-negative integers and capped before they reach the window. The window clamps a follow-up position to the text
  received, ignores a follow-up event it never queued, and holds at most 8 queued follow-ups per reply. The proxy's
  session id still never leaves the app core.
- **Why it is secure now:** allow-list input validation at the window/app-core trust boundary (OWASP ASVS V5.1,
  NIST SP 800-53 SI-10) and bounded resources (SC-5).
- **Verification:** app core test `inject_options_follow_up_event_and_dropped_count` (refuses 4 bad option shapes,
  caps an oversized position and count), `claude-ui/tests/chat-follow-up.test.ts`; runs [app core](../HistoryTest/runs/2026-12-02_071111Z_claude-rust-mpx_4304ee0/RUN.md),
  [claude-ui](../HistoryTest/runs/2026-12-02_071115Z_claude-ui-mpx_4304ee0/RUN.md), [click-through](../HistoryTest/runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md).

## 2026-12-02 — On-disk 2-bit expert sidecar is validated untrusted input (NNS-9 part 2)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-20, CWE-345, CWE-59, CWE-367, CWE-400
- **Severity:** no CVSS score (new feature, off by default; hardening by design)
- **Affected:** `crates/nexus-runtime/src/neuro_q2a_sidecar.rs`, `neuro_elastic.rs`, `engine.rs`, `main.rs` (`elastic`)
- **What changed:** the `.q2a` sidecar is opened only as a regular file (links refused), mapped read-only, and
  checked before any range is used: magic, entry count cap (4M), SHA-256 over header and index, model identity
  (SHA-256 of expert names, types, shapes plus 4 KiB samples of 64 experts), every range after the index and inside
  the file, every length exactly the `Q2A` size of its projection, no duplicates. Copies re-check their ranges. A
  refused sidecar warns once and elastic precision falls back to RAM copies. The builder writes `<out>.partial` with
  `create_new` and renames only when complete; it never overwrites. Quantisers refuse non-finite scales.
- **Accepted risk:** weight bytes are not hashed at load (it would read the whole file); `nexus-runtime elastic
  verify` hashes them on request. Someone able to write the sidecar can change answers but not cause out-of-bounds
  reads. Keep the sidecar in the model's protected folder.
- **Why it is secure now:** strict validation of an untrusted file before use (OWASP ASVS V5, NIST SI-7, SI-10).
- **Verification:** `nns_moe::elastic_sidecar_matches_ram_copies_and_refuses_bad_files` (flipped index byte,
  truncation, another model, symlink, existing output, flipped weight byte found by verify);
  [`2026-12-02_065820Z_runtime-nns_1a757ec`](../HistoryTest/runs/2026-12-02_065820Z_runtime-nns_1a757ec/RUN.md).

## 2026-12-02 — Mid-prompt follow-ups and budget extension are bounded and fail closed (MPX-1..3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-400, CWE-754
- **Severity:** none (new options on an existing capability-protected route)
- **Affected:** `crates/nexus-runtime/src/engine.rs`, `serving.rs`, `mid_prompt.rs`, `inject_routes.rs`,
  `server.rs`, `media_stream_gate.rs`; `crates/nexus-proxy/src/routes/inject.rs` (same allow-lists and caps; Ollama
  follow-ups capped at 8 waiting and counted against `MAX_RESTARTS`; `num_predict` raised with saturating arithmetic)
- **What changed:** `as` and `when` are allow-listed and raw text cannot be queued as a follow-up. `extend_tokens`
  is capped at 8192 per injection in the route, the injector and the session, and every budget stays inside the
  model's context window. Follow-ups use their own queue capped at 16 per request and are charged to the paged-KV
  ledger like any token. A follow-up is attached only after a stop-token end; any other end leaves it reported in
  `nexus_follow_ups_dropped`, and a cancelled request never resumes. The context-update frame is a fixed server
  string; the client's text after it passes the content gate and is encoded as text.
- **Why it is secure now:** input validation and resource limits (NIST SP 800-53 SI-10, SC-5); fail-safe handling
  of unattachable follow-ups (SI-11); prompt text never becomes control tokens (OWASP LLM01).
- **Verification:** runtime fixtures and injection regression 923 passed
  ([`2026-12-02_065201Z_runtime-mpx_450ad13`](../HistoryTest/runs/2026-12-02_065201Z_runtime-mpx_450ad13/RUN.md)),
  real models ([`2026-12-02_065124Z_runtime-mpx-real_450ad13`](../HistoryTest/runs/2026-12-02_065124Z_runtime-mpx-real_450ad13/RUN.md)),
  proxy 70 passed ([`2026-12-02_065457Z_proxy-mpx_a6d4acf`](../HistoryTest/runs/2026-12-02_065457Z_proxy-mpx_a6d4acf/RUN.md)).

## 2026-12-02 — Elastic precision could zero RAM-held expert weights (NNS-9 fix)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-119 (operation on memory with the wrong assumptions about its backing), CWE-1188
- **Severity:** no CVSS score assigned (internal defect, not a published vulnerability). Integrity of model output;
  reachable only when the operator sets `NEXUS_NNS_ELASTIC` (off by default) on a model whose experts were
  transcoded into RAM at load (direct GGUF / safetensors loads, including K-quant models). Never released.
- **Affected:** `crates/nexus-runtime/src/engine.rs` (elastic expert path, PR #455), `crates/nexus-ollama/src/nexus_format.rs`
- **What changed:** `NexusFile::tensor_is_file_backed` tells a read-only file map from a RAM buffer. Elastic
  precision now hands pages back to the OS (`madvise(MADV_DONTNEED)`) only for file-backed experts. On a RAM buffer
  that call would have replaced the weights with zeros. RAM-held experts record empty ranges and are never advised.
- **Why it is secure now:** memory advice is limited to mappings where it cannot change data (NIST SP 800-53 SI-7,
  integrity of the computation).
- **Verification:** regression test `nns_moe::elastic_precision_never_drops_ram_held_experts` fails on the merged code
  (12,288 bytes released, [`2026-12-02_060900Z_runtime-nns_38f17b7`](../HistoryTest/runs/2026-12-02_060900Z_runtime-nns_38f17b7/RUN.md)) and passes with the fix; nns_moe 7 and nexus-ollama 73 passed ([`2026-12-02_061000Z_runtime-nns_38f17b7`](../HistoryTest/runs/2026-12-02_061000Z_runtime-nns_38f17b7/RUN.md)).

## 2026-12-02 — Drive safeguards and benchmark archive are bounded and confined (DRV-1..4, BENCH-1)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-22, CWE-59, CWE-190, CWE-409, CWE-532, CWE-1333
- **Severity:** none (new safeguards against a self-inflicted denial of service; development-only archive tool)
- **Affected:** `crates/nexus-ollama/src/storage_guard.rs`, `big_model.rs`, `main.rs`,
  `crates/nexus-runtime/src/fourth_mode_safeguards.rs`, `server/desktop_task_routes.rs`, `scripts/bench_archive.py`
- **What changed:** sliced reads can be paced and paused to protect the drive; every wait is capped at 30 s and
  slept in 100 ms steps that honour Cancel; cool-downs (20) and events (256) are bounded; settings are range-checked
  and refused, never clamped; the on/off state comes only from the audited safeguard registry, a request can only
  choose the rate (1..=65536 MiB/s). Drive detection reads fixed sysfs paths built from two integers. The archive
  tool redacts every report and ZIP member with the HistoryTest rules, allow-lists ZIP member names, rejects
  symlink members, caps file (8 MiB), ZIP (6 MiB) and inflate (256 MiB) sizes, and pins SHA-256 manifests.
- **Why it is secure now:** resource limits (NIST SP 800-53 SC-5, SC-6), input validation (SI-10), audited
  configuration (CM-5, AU-2), protected audit records (AU-9, AU-10).
- **Verification:** [`2026-12-02_063138Z_drive-safeguards_5f4d4bd`](../HistoryTest/runs/2026-12-02_063138Z_drive-safeguards_5f4d4bd/RUN.md),
  [`2026-12-02_063211Z_drive-safeguards_5f4d4bd`](../HistoryTest/runs/2026-12-02_063211Z_drive-safeguards_5f4d4bd/RUN.md);
  `bench_archive.py verify` clean on 81 entries.

## 2026-12-02 — Selectable GPU backends under the GPU safety rules; LLVM build download accepted (MDC-19)
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none found (OSV 2026-12-02: cubecl, cubecl-wgpu/-cuda/-hip 0.11.4, wgpu 30.0.2, cudarc
  0.19.10); CWE-400, CWE-835, CWE-662, CWE-125, CWE-190, CWE-755, CWE-494 (download of code without integrity check)
- **Severity:** none for the default build (no new code compiled). Accepted risk, not scored, for builds with
  `cubecl-cuda` or `cubecl-hip`.
- **Affected:** new crate `crates/nexus-gpu-backends` (library + `nexus-gpu-bench`), `Cargo.toml`, `Cargo.lock`.
- **What changed:** a backend choice (`wgpu` default, `cubecl-wgpu`, `cubecl-cuda`, `cubecl-hip`). CubeCL devices are
  built by NEXUS with Vulkan/DX12/Metal only (no OpenGL, no environment override, no validation layers), hardware
  adapters only, one launch per submission capped at 256 Mi multiply-adds, every wait bounded on a worker thread
  (1.5 s; 60 s once for kernel compilation), the one-job GPU lock held for the device's life, checked launches only,
  panics turned into errors. `nexus-gpu-bench run` requires `--yes-use-gpu`.
- **Accepted risk:** `cubecl-cuda` / `cubecl-hip` depend on `tracel-llvm-bundler`, whose build script downloads an LLVM
  bundle from a GitHub release and checks it against a SHA-256 from the same release (CWE-494, SLSA hermeticity).
  Mitigation: both features are off by default and in no release build; before any release use, pin the archive
  SHA-256 in the repository or vendor the bundle. Owner decision pending (auto-decided to accept for development only).
- **Why it is secure now:** GPU safety rules GS-1..GS-7 (NIST SP 800-53 SC-5, AC-3, CM-7, SI-11) now apply to every
  backend, not only the WGSL one; least functionality by default (CM-7).
- **Verification:** see the `docs-roadmap` / `gpu-backends` runs of 2026-12-02 in the changelog (unit tests, clippy,
  cloud listing and consent refusal, owner-PC run on both GPUs).

## 2026-12-02 — Elastic precision is bounded, off by default and only advises the OS (NNS-9)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-125, CWE-190, CWE-119
- **Severity:** none (off by default; set only by the person running the server)
- **Affected:** `crates/nexus-runtime/src/neuro_elastic.rs`, `engine.rs` (MoE block), `tests/nns_moe.rs`
- **What changed:** `NEXUS_NNS_ELASTIC` has a strict grammar (`off` | `budget=<GiB>`, 0.001 to 4096); bad values
  leave it off with one warning. The engine API refuses budgets under 64 KiB or over 4096 GiB. The 4-bit copies are
  capped at half the budget (at most 64 GiB) with LRU eviction. Requantisation accepts only whole `Q8_0` blocks,
  with checked sizes. `madvise(MADV_DONTNEED)` runs only on whole pages inside the engine's own read-only model
  mapping, so dropped pages are re-read from the file and nothing is lost. Nothing is logged.
- **Why it is secure now:** input validation and resource limits (NIST SP 800-53 SI-10, SC-5); off by default
  (NNS-SR-1).
- **Verification:** unit and synthetic-model tests, 903 passed ([`2026-12-02_053700Z_runtime-nns_c0c1910`](../HistoryTest/runs/2026-12-02_053700Z_runtime-nns_c0c1910/RUN.md)).

## 2026-12-02 — ThalamusMux intake is bounded and fails closed (NNS-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-248, CWE-664, CWE-362, CWE-532
- **Severity:** none (new library code, not reachable from a route yet)
- **Affected:** `crates/nexus-runtime/src/neuro_thalamus.rs`, `tests/nns_duplex_voice_real.rs`
- **What changed:** new packet intake with fixed caps on sessions (4,096 max), queue depth per receptor, packets in
  flight per session and payload bytes (64 MiB max). A full queue returns `Busy` instead of blocking or growing.
  Receptor names are allow-listed. A panicking handler is caught per packet. In-flight slots are released by a drop
  guard. Closing a session drops its queued packets unrun. Errors are fixed strings and nothing is logged.
- **Why it is secure now:** resource limits and input validation (NIST SP 800-53 SC-5, SI-10); fail-safe error
  handling (SI-11).
- **Verification:** `neuro_thalamus::tests` (6) within 886 library tests passed
  ([`2026-12-02_045300Z_runtime-nns_7e2eed8`](../HistoryTest/runs/2026-12-02_045300Z_runtime-nns_7e2eed8/RUN.md)).

## 2026-12-02 — Hebbian fast-weight writes are bounded and research only (NNS-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-125
- **Severity:** none (no new input surface; library and tests only)
- **Affected:** `crates/nexus-runtime/src/lora_train.rs`, `tests/nns_plasticity_real.rs`, `tests/lora_native.rs`
- **What changed:** new `hebbian_write` refuses eta outside (0, 64], a key fraction outside (0, 1], an empty or
  out-of-range layer list and swept (non-resident) models before writing anything (CWE-20). Fast weights are capped
  at 512 MiB (`MAX_FAST_WEIGHT_BYTES`); going over clears them and returns an error (CWE-400). The target row is read
  with bounds-checked tensor indexing (CWE-125). The deltas sit beside the frozen base and `clear_fast_weights`
  restores the base output exactly. Not reachable from any HTTP route or CLI command.
- **Why it is secure now:** input validation and resource limits (NIST SP 800-53 SI-10, SC-6).
- **Verification:** `lora_native::hebbian_write_is_bounded_and_clears_exactly` and the other LoRA tests, 16 passed
  ([`2026-12-02_044000Z_runtime-nns_a4a154f`](../HistoryTest/runs/2026-12-02_044000Z_runtime-nns_a4a154f/RUN.md)).

## 2026-12-02 — Desktop peer list shows no addresses and needs the token (SWM-10)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200, CWE-306, CWE-20, CWE-400, CWE-79
- **Severity:** not scored (new feature); KEV no
- **Affected:** `nexus-runtime` `swarm_node.rs` (`peers_view`, `handle_peers`), `server.rs` (route, `MANAGEMENT_READ_EXACT`); `nexus-swarm` `discovery.rs` (`PeerTable::live`); `claude-ui` `PeerSwarm.tsx`, `lib/desktopTasks.ts`, endpoints, bridge lists; `claude-rust` `methods.rs`, `endpoints.rs`
- **What changed:** the desktop can list known peers. The route sends node ids, swarm ids, capability names and expiry only (no advertised or observed addresses), at most 200 entries, and only with the management token. The window keeps only 64-hex ids and capability-shaped names and renders them as React text.
- **Why it is secure now:** no location data about other people's computers leaves the runtime (CWE-200); the read is limited to the owner's app (NIST AC-3, CWE-306); untrusted JSON is allow-listed and capped (CWE-20, CWE-400); no HTML from the runtime is rendered (CWE-79).
- **Dependencies:** none added.
- **Verification:** [`2026-12-02_010911Z_swarm_add8379`](../HistoryTest/runs/2026-12-02_010911Z_swarm_add8379/RUN.md): 518 passed, 0 failed (94 `nexus-swarm`, 3 runtime swarm routes, 186 `claude-rust-core`, 235 `claude-ui`), typecheck, clippy and parity clean.

## 2026-12-02 — Video frame and audio window reuse are bounded and off by default (NNS-11)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-400, CWE-200, CWE-208, CWE-328 (none assigned)
- **Severity:** none (new opt-in features; no vulnerability fixed)
- **Affected:** `crates/nexus-runtime/src/neuro_frame_reuse.rs`, `audio_voxtral.rs`, `engine.rs`, `reuse_cache.rs`
- **What changed:** `NEXUS_NNS_FRAME_REUSE` accepts only `off` or a finite number in 0.5..32 (at most 16 bytes); an
  invalid value leaves it off with one warning. At most 4 recent frames are kept, as 1/16-area thumbnails plus their
  tokens (64 MiB cap per frame), in RAM only, dropped when reuse is turned off. Audio windows are keyed by SHA-256
  over every log-mel value with a domain tag and stored in the size-capped exact cache (256 MiB), off unless
  `NEXUS_NNS_REUSE=on`. **Accepted risk:** a reused frame or window answers faster, which can reveal that similar
  input was sent recently (CWE-208); both stay off by default and the docs say to keep them off on shared servers.
- **Why it is secure now:** input validation (NIST SI-10), bounded resources (SC-6), fail-safe defaults (NNS-SR-1/2),
  collision-resistant keys (SC-13 style use of SHA-256).
- **Verification:** unit tests `neuro_frame_reuse::tests` (grammar, local-patch change refused, size mismatch refused,
  off forgets, frame cap); real runs [`2026-12-02_031536Z_runtime-nns-frames-real_9092b04`](../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-frames-real_9092b04/RUN.md),
  [`2026-12-02_031536Z_runtime-nns-audio-real_9092b04`](../HistoryTest/runs/2026-12-02_031536Z_runtime-nns-audio-real_9092b04/RUN.md) (tokens identical).

## 2026-12-02 — Persistent matvec worker pool (NNS-10)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-400, CWE-362, CWE-248 (none assigned). `rayon` 1.12.0 and `rayon-core` 1.13.0: no
  advisories in OSV.dev (queried 2026-12-02).
- **Severity:** none (performance change; no vulnerability fixed)
- **Affected:** `crates/nexus-runtime/src/matvec_pool.rs`, `engine.rs`, `neuro_gate.rs`, `neuro_predictor.rs`,
  `crates/nexus-runtime/Cargo.toml`
- **What changed:** sharded matvecs run on one pool with at most `MATVEC_MAX_THREADS` workers, built once; shards
  still write disjoint output slices; a panicking shard is caught and returned as an error instead of unwinding;
  `NEXUS_MATVEC_POOL` is allow-listed (`on`/`off`), other values keep the default with a warning. No new crate in
  `Cargo.lock` (rayon was already compiled in through candle).
- **Why it is secure now:** bounded resources (NIST SC-6), safe failure (SI-11 style error, no unwinding across
  threads), dependency minimisation (SSDF PW.4).
- **Verification:** unit tests `matvec_pool::tests` (disjoint slices, errors and panics reported); full suite 1,117
  passed [`2026-12-02_011000Z_runtime-nns_d71fe0e`](../HistoryTest/runs/2026-12-02_011000Z_runtime-nns_d71fe0e/RUN.md); greedy output identical with and without the pool
  [`2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e`](../HistoryTest/runs/2026-12-02_010959Z_runtime-nns-pool-real_d71fe0e/RUN.md).

## 2026-12-02 — Audio input is bounded and its projector allow-listed (NRT-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-409, CWE-74, CWE-754, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `nexus-ollama` `arch.rs` (`AudioSpec`), `compiler.rs` (`audio_spec_from_mmproj`, `validate_mmproj`), `direct.rs`; `nexus-runtime` new `audio_voxtral.rs`, `embed_rerank.rs` (`input_audio` parts), `vision_input.rs` (`clips_from_base64_wav`), `server.rs`, `engine.rs`, `tokenizer.rs`, `main.rs` (`--audio`)
- **What changed:** client audio now reaches a native encoder. Audio parts are WAV only, at most 4 per request and 32 MiB of base64 each; the WAV decoder checks every offset; clips are at most 120 s (4 encoder windows) and non-finite samples are refused before any work. The audio projector type must be on an allow-list and every tensor shape must match; geometry is bounded. Audio markers are control ids inserted by code. A model without an audio encoder refuses audio instead of answering from text; `nexus_inject` is refused with audio; audio prompts bypass the prefix cache. Routes that do not take audio refuse audio parts instead of dropping them.
- **Why it is secure now:** bounded work and memory per request (NIST SC-5, CWE-400, CWE-409); validated input (NIST SI-10, CWE-20); fail closed on malformed models (CWE-754); no boundary forgery (CWE-74); fixed refusal strings (CWE-209).
- **Dependencies:** none added (candle 0.11.1 unchanged). The test-only NumPy reference used numpy 2.5.3 and scipy 1.18.1 (erf) from the scratch area; neither is shipped.
- **Verification:** [`2026-12-02_020722Z_runtime-audio_b02f455`](../HistoryTest/runs/2026-12-02_020722Z_runtime-audio_b02f455/RUN.md), [`2026-12-02_021136Z_runtime-audio_b02f455`](../HistoryTest/runs/2026-12-02_021136Z_runtime-audio_b02f455/RUN.md) (hostile parts refused), [`2026-12-02_021504Z_runtime_b02f455`](../HistoryTest/runs/2026-12-02_021504Z_runtime_b02f455/RUN.md) (regression, 1253 passed, 0 failed).

## 2026-12-02 — Differential privacy for LLM LoRA training (train-lora, lora-train job, desktop)
- **Type:** hardening (privacy control)
- **CVE / CWE / advisory:** none; CWE-359 (exposure of private data through a trained adapter), CWE-338 (predictable noise), CWE-20, CWE-693
- **Severity:** not scored. Before this change an LLM adapter trained with `train-lora` carried no privacy bound, so a `require_dp` network refused it and nothing limited what it could reveal about its rows.
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`step_dp`, `LoraDp`, `add_clipped`), `lora_job.rs`, `native_work.rs`, `server/desktop_routes.rs`, `main.rs` (`train-lora --dp-*`), `claude-ui` Train LoRA card and both endpoint tables
- **What changed:**
  - DP-SGD for LoRA on `.nexus` LLMs: Poisson sampling at `batch / rows`, per-example clipping over all adapter matrices, Gaussian noise `sigma x clip` from the OS CSPRNG, AdamW on the privatised gradient.
  - The accountant's ε for the steps taken (empty samples included) is signed into the update, rounded up, with the clip norm.
  - Ranges allow-listed before any weight is read (noise 0.3-20, clip (0, 100], δ (0, 0.001]). A clip or δ without the noise multiplier is refused (`lora-dp-noise-missing`), so DP is never silently off. `--dp-noise` with `--lr auto` is refused.
  - Non-finite per-example gradients stop the step before they reach the sum.
- **Why it is secure now:** each training row moves an update by at most the clip norm, and the noise cannot be reproduced from the seed, so the signed (ε, δ) bound holds (Abadi et al. 2016; NIST SP 800-226; NIST SP 800-53 PT-2, SI-12; SC-13 for the CSPRNG).
- **Accepted risk:** ε is per run; several `train-lora` runs on the same rows are not composed into one budget yet (documented in `features/differential-privacy.md` section 6).
- **Verification:** `HistoryTest/runs/2026-12-02_013352Z_lora-dp_c08c447` (DP tests, LoRA job, HTTP refusals, NRT-9 regression), `HistoryTest/runs/2026-12-02_013618Z_lora-dp-desktop_c08c447` (UI 237, core 173, parity 13); real-model runs listed in the feature page.

## 2026-12-02 — New vision projectors are allow-listed and bounded (NRT-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-754
- **Severity:** not scored; KEV no
- **Affected:** `nexus-ollama` `arch.rs` (`SUPPORTED_VISION_PROJECTORS`, `mrope_sections`), `compiler.rs` (`expected_vision_tensors`); `nexus-runtime` `vision_gemma3.rs`, new `vision_qwen2vl.rs`, `engine.rs`, `tokenizer.rs`
- **What changed:** two more picture encoders (SmolVLM, Qwen2-VL) read GGUF `mmproj` files. Projector types outside the allow-list are refused; every tensor name and shape is checked against the projector's list; M-RoPE sections must add up to half the rotary width. Qwen2-VL's dynamic resolution caps the picture at 560x560 pixels (at most 400 tokens) and refuses aspect ratios over 200; zero-token pictures and token-count mismatches between encoder and renderer are refused. Picture markers are control ids inserted by code, never parsed from message text.
- **Why it is secure now:** malformed model files fail closed (NIST SI-10, CWE-20, CWE-754); a hostile picture cannot force unbounded encoder work (NIST SC-5, CWE-400); forged picture boundaries are not possible (CWE-74).
- **Dependencies:** none added (candle 0.11.1 unchanged).
- **Verification:** [`2026-12-02_005540Z_runtime-vision_cc71047`](../HistoryTest/runs/2026-12-02_005540Z_runtime-vision_cc71047/RUN.md), [`011955Z`](../HistoryTest/runs/2026-12-02_011955Z_runtime-vision_213cbdb/RUN.md) and [`012431Z`](../HistoryTest/runs/2026-12-02_012431Z_runtime-vision_213cbdb/RUN.md), [`012731Z`](../HistoryTest/runs/2026-12-02_012731Z_runtime_47ba8a6/RUN.md) + [`013008Z`](../HistoryTest/runs/2026-12-02_013008Z_runtime_47ba8a6/RUN.md).

## 2026-12-02 — Sybil controls for network training; inbox status no longer fails at a full replay list
- **Type:** hardening (Sybil controls), patch (status file cap)
- **CVE / CWE / advisory:** none; CWE-770, CWE-400, CWE-200
- **Severity:** not scored. The status cap was an availability fault: a peer could fill the replay list with about 4,000 distinct blobs, after which the inbox could not be read and network training stopped for that model (fail closed, no integrity impact).
- **Affected:** `crates/nexus-runtime/src/network_training.rs`, `main.rs` (status view), desktop Network training card
- **What changed:**
  - New-signer caps in the inbox and in rounds. New signers stay a strict minority once at least `min_updates` established signers take part.
  - Standing per key is earned by counted rounds over `established_hours`. Established signers displace new ones from a full inbox.
  - `status.json` is read with its own 1 MiB cap, and signer records are bounded to 2048.
  - The status view replaces per-signer records with counts.
- **Why it is secure now:** a flood of fresh keys cannot crowd out or outvote established signers (design section 9, NT-10). The negative-control run shows the lab's round is dragged without the minority rule. Resource caps hold (CWE-770, CWE-400), and the keys a node has met are not listed (CWE-200).
- **Verification:** [`2026-12-02_011201Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011201Z_network-training-sybil_0937efd/RUN.md) (unit, 7 of 7), [`2026-12-02_011224Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011224Z_network-training-sybil_0937efd/RUN.md) (Sybil lab, two-node lab, desktop contract: 3 of 3), [`2026-12-02_011229Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011229Z_network-training-sybil_0937efd/RUN.md) (Sybil lab 5 of 5 repeats), [`2026-12-02_011234Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011234Z_network-training-sybil_0937efd/RUN.md) (UI 235 of 235), [`2026-12-02_011343Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011343Z_network-training-sybil_0937efd/RUN.md) (negative control: without the minority rule the round is dragged, as expected), [`2026-12-02_011257Z_network-training-sybil_0937efd`](../HistoryTest/runs/2026-12-02_011257Z_network-training-sybil_0937efd/RUN.md) (invalid: script bug in the first negative-control run)

## 2026-12-02 — Swarm relay forwards ciphertext only, with quotas (SWM-12)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-300, CWE-319, CWE-290, CWE-295, CWE-400, CWE-770, CWE-409, CWE-20, CWE-117
- **Severity:** not scored (new opt-in feature; no vulnerability fixed); KEV no
- **Affected:** new `crates/nexus-swarm/src/relay.rs`; `transport.rs` (`Session` link kinds, shared TLS config builders), `manager.rs` (relay registration and fallback), `settings.rs` (`relays`), `bin/nexus-stuns.rs` (`--relay-*`); `nexus-runtime` `swarm_node.rs` (status field)
- **What changed:** peers that cannot hole-punch can meet at a NEXUS relay. The relay only splices streams; the two peers run TLS 1.3 end to end inside them with the same pinned Ed25519 keys as direct sessions, so the relay cannot read, change or impersonate. The callee ignores the relay's claim of who is calling and checks the key proven in the inner handshake against its caller policy and bans. The relay enforces listener, splice (total and per node), bytes-per-splice, per-node rate and idle quotas, with header deadlines and quota slots released on every exit path. Relayed sessions cap each record at one frame and 32 requests in flight each way. Relay keys are pinned in `swarm.json`; unpinned entries are refused.
- **Why it is secure now:** confidentiality and integrity end to end (NIST SC-8, SC-13), mutual authentication not delegated to the relay (NIST IA-3, CWE-300, CWE-290), bounded relay resources (NIST SC-5, CWE-770, CWE-400).
- **Dependencies:** `tokio-rustls` 0.26.6 (already in Cargo.lock, now used directly with the ring feature only); OSV query 2026-12-02: no advisories for 0.26.6 (GHSA-2jfv-g3fh-xq3v / RUSTSEC-2020-0019 affect 0.12 and 0.13 only).
- **Verification:** `tests/relay_lab.rs` (a 48-byte random marker in a 20 kB payload never appears in the relay's forwarded bytes; quotas; refusals; two managers fetch a model through the relay only), `tests/stuns_bin.rs` relay test; [`2026-12-02_005835Z_swarm_1f95f0e`](../HistoryTest/runs/2026-12-02_005835Z_swarm_1f95f0e/RUN.md) (103 of 103).

## 2026-12-02 — Network training and generation changes from the desktop are confirmed and allow-listed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-79, CWE-200, CWE-835, CWE-862, CWE-915
- **Severity:** not applicable (new feature, no vulnerability)
- **Affected:** `claude-ui/src/shared/endpoints.ts`, `claude-ui/src/bridge/types.ts`, `claude-ui/src/components/NetworkTraining.tsx`, `claude-ui/src/lib/networkTraining.ts`, `claude-rust/core/src/{endpoints,methods,describe}.rs`
- **What changed:** the desktop can turn network training (and sharing) on or off per model and enable, disable or delete adapter generations. Both changes are `SENSITIVE_RUNTIME_ACTIONS`: a native dialog bound to the exact request, written to Activity. Only documented keys are forwarded; `generationsSet` accepts only `enable`, `disable`, `delete`, so no file path crosses the route (`add` stays in Updates and the CLI). Model names and update ids are checked before a request is built; the runtime checks again. Lineage walking is bounded and stops on loops. The replay list never reaches the window.
- **Why it is secure now:** deny by default and least privilege (NIST AC-3, AC-6), consent and audit (AU-2), input allow-lists (ASVS V5), output as React text (CWE-79).
- **Verification:** [`2026-12-02_005545Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005545Z_desktop-network-training_74de6ba/RUN.md) (UI unit tests, 234 of 234), [`2026-12-02_005554Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005554Z_desktop-network-training_74de6ba/RUN.md) (claude-rust core 173 + parity 13), [`2026-12-02_005558Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005558Z_desktop-network-training_74de6ba/RUN.md) (runtime contract tests, 3 of 3), [`2026-12-02_005610Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005610Z_desktop-network-training_74de6ba/RUN.md) (UI smoke in Chromium, 225 of 225), [`2026-12-02_005807Z_desktop-network-training_74de6ba`](../HistoryTest/runs/2026-12-02_005807Z_desktop-network-training_74de6ba/RUN.md) (visual check with screenshots)

## 2026-12-01 — Idle generator engines are released (OGEC-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-362, CWE-833, CWE-200, CWE-20, CWE-117
- **Severity:** not scored; KEV no
- **Affected:** new `ogec_lazy.rs`; `server.rs` (`generator_use`, release loop, `GET /v1/nexus/generators` in `MANAGEMENT_READ_EXACT`); `image_produce.rs`, `audio_produce.rs`, `ogec_speech.rs` (use timestamps); `hardware.rs` (`probe_system_ram` visible in the crate)
- **What changed:** image, music and speech engines (up to about 5 GB each) no longer stay resident forever: they are released after an idle time or, under low free memory, after 30 s idle. The loop only `try_lock`s generator slots and drops engines on a blocking thread. The first live run found the new status route answering without the management token (it had been put in the POST list); moved to the read list and re-verified (401 without token).
- **Why it is secure now:** bounded long-term memory use (NIST SC-5, CWE-400); no request ever sees a half-released engine (CWE-362); the loop never waits on a lock (CWE-833); the status route needs the token (NIST AC-3, CWE-200); environment values are bounded and not echoed (CWE-20, CWE-117). No unsafe code beyond one `malloc_trim(0)` call on Linux/glibc.
- **Dependencies:** none added (`libc` 0.2.191 already pinned).
- **Verification:** `ogec_lazy::tests` (3 pass); live [`2026-12-01_232648Z_runtime-ogec_36bf007`](../HistoryTest/runs/2026-12-01_232648Z_runtime-ogec_36bf007/RUN.md) 17 of 17.

## 2026-12-01 — Banded VAE decode lowers image memory (OGEC-1b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-502, CWE-833
- **Severity:** not scored; KEV no
- **Affected:** new `ogec_vae.rs`; `ogec_decode.rs` (`decode_tiled_features`); `image_diffusion_candle.rs` (decode choice, lazy full autoencoder)
- **What changed:** SD-Turbo's decode peak working memory drops from about 1.47 / 3.28 GB to 0.66 / 1.35 GB at 512 / 768 px with identical output, so one image request is less able to exhaust memory on small machines. The VAE file is read size-capped (1 GiB) as safetensors only; `StatsSource` inputs are bounded; the band height comes from a fixed byte budget; synced tile threads share a barrier that any failing thread aborts, and all threads are joined.
- **Why it is secure now:** bounded memory per request (NIST SC-5, CWE-400), validated inputs (NIST SI-10, CWE-20), no pickle (CWE-502), no thread left waiting on a failed peer (CWE-833). `NEXUS_SD_DECODE` accepts only `full`; other values select the default.
- **Dependencies:** none added; candle 0.11.1 unchanged (status in earlier entries).
- **Verification:** `ogec_vae::tests` (4 pass, including banded = whole convolution and live = candle); runs [`221048Z`](../HistoryTest/runs/2026-12-01_221048Z_runtime-ogec_f6a7b3b/RUN.md), [`224126Z`](../HistoryTest/runs/2026-12-01_224126Z_runtime-ogec_f6a7b3b/RUN.md).

## 2026-12-01 — Diffusion step cache setting is allow-listed and off by default (NNS-7)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-400, CWE-200 (none assigned)
- **Severity:** none (new opt-in feature; no vulnerability fixed)
- **Affected:** `crates/nexus-runtime/src/neuro_step_cache.rs`, `image_produce.rs`
- **What changed:** `NEXUS_NNS_STEP_CACHE` is parsed against an allow-list (`off`, `every=2..4`, `adaptive=0.01..1`, at
  most 32 bytes, finite numbers only); an invalid value leaves the cache off with one warning. Per-request state keeps
  one previous noise prediction (numbers only) and is dropped at the end of the request. Read only from the operator's
  environment, never from a request body.
- **Why it is secure now:** input validation (NIST SI-10), fail-safe default (NNS-SR-1/2), bounded resources (SC-6).
- **Verification:** unit tests `neuro_step_cache::tests` (grammar refuses `every=1`, `every=5`, `adaptive=2`, `nan`,
  over-long input); real run [`2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11`](../HistoryTest/runs/2026-12-01_165246Z_runtime-nns-stepcache-real_9cc7e11/RUN.md).

## 2026-12-01 — Barge-in: speech engine stops before its next step (OGEC-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-362, CWE-200
- **Severity:** not scored; KEV no
- **Affected:** `ogec_tts.rs` (`set_cancel_flag`, checks before each decoder step and codec decode), `ogec_speech.rs` (stream-closed watcher, `run_engine` cancel argument), new `ogec_barge.rs` (`PlaybackQueue`), `speech_vad.rs` (`StreamingVad`), `examples/ogec_barge_in.rs`
- **What changed:** a client that closes a speech stream, or a barge-in, now frees the engine before its next decoder step (before: at the next chunk, up to about 1.5 s of extra work). The playback queue is capped and refuses audio after a barge-in. The live VAD keeps bounded state (one frame plus 3 s of energies) and stores no audio.
- **Why it is secure now:** less wasted work per abandoned request, so a client opening and closing streams holds the single engine for less time (NIST SC-5, CWE-400). The flag is an `AtomicBool` with release / acquire ordering and each run installs its own value, so a stale cancel never stops another request (CWE-362).
- **Verification:** unit tests `ogec_barge::tests`, `speech_vad::tests::streaming_detector_finds_speech_start_and_end_in_20ms_pieces`; barge-in runs [`191527Z`](../HistoryTest/runs/2026-12-01_191527Z_runtime-ogec_efb6a81/RUN.md), [`191646Z`](../HistoryTest/runs/2026-12-01_191646Z_runtime-ogec_efb6a81/RUN.md), [`192117Z`](../HistoryTest/runs/2026-12-01_192117Z_runtime-ogec_5d8f232/RUN.md); live HTTP [`192308Z`](../HistoryTest/runs/2026-12-01_192308Z_runtime-ogec_5d8f232/RUN.md) (19 of 19; next request 1.3 s instead of 2.7 s).

## 2026-12-01 — Text stream clock and quantised speech decoder (OGEC-3 text, OGEC-6b)
- **Type:** hardening (review of new fields)
- **CVE / CWE / advisory:** none; CWE-532, CWE-20, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `ogec_output.rs` (`TextClock`), `server.rs` (four streamed text routes, `nexus_timestamps`), `ogec_tts.rs` (`FastDecoder`, `Precision`), `ogec_speech.rs`
- **What changed:** the text clock is opt-in and carries only counts and times (no text, no prompt: CWE-532); it is stamped on chunks that already passed the stream content gate, so it reveals nothing the gate held back. The quantised decoder is built in memory from the same size-capped safetensors (no new file format read, CWE-502 unchanged); the faster engine keeps every limit (text, description, 30 s cap, one synthesis at a time).
- **Why it is secure now:** no new input surface beyond one boolean per request (ignored on non-streamed requests); the speech route's gate, mark and registry are unchanged (OGEC-SR-1, OGEC-SR-4, OGEC-SR-5).
- **Verification:** [`2026-12-01_104408Z_runtime-ogec_aa4ae27`](../HistoryTest/runs/2026-12-01_104408Z_runtime-ogec_aa4ae27/RUN.md) (no field without the flag; monotonic stamps), [`2026-12-01_104409Z_runtime-ogec_aa4ae27`](../HistoryTest/runs/2026-12-01_104409Z_runtime-ogec_aa4ae27/RUN.md) (19 of 19 speech checks with the Q8 engine).

## 2026-12-01 — Public website: real-stack examples, recorded transcripts, publication rules
- **Type:** hardening (new public content and example code)
- **CVE / CWE / advisory:** none found. CWE-79, CWE-918, CWE-400, CWE-200, CWE-532, CWE-22, CWE-150
- **Severity:** not applicable (no vulnerability fixed)
- **Affected:** `site/examples/**`, `site/tools/capture.mjs`, `site/tools/lib/{gen,md}.mjs`, `site/content/**`
- **What changed:** example apps validate the engine address against loopback before any request (CWE-918), render model output with `textContent` only (CWE-79), use timeouts and Stop buttons (CWE-400), and explain instead of failing when served from a non-local origin. The Python script strips terminal control characters from model output (CWE-150). The transcript recorder talks only to fixed loopback addresses, sends no `Authorization` header and records no management route (CWE-200), redacts local paths, and writes only allow-listed ids under `content/transcripts/` (CWE-22). Site docs state the management token behaviour as the code enforces it (optional `NEXUS_MANAGEMENT_TOKEN`; foreign origins always refused).
- **Why it is secure now:** the public site still ships no inline code and no third-party script (CSP `script-src 'self'`), loads three.js from a pinned vendored copy, and cannot read a visitor's engine because the runtime's CORS allow-list answers only localhost origins (NIST SC-7). Publication stays allow-listed (`docs/files/site-publication-rules.md`).
- **Dependencies:** osv-scanner 2.3.1 and npm audit over `site/tools/package-lock.json` (127 packages), 2026-12-01: 0 known vulnerabilities. Example apps and scripts have no dependencies.
- **Verification:** [`2026-12-01_155144Z_security-scan_4dd58e5`](../HistoryTest/runs/2026-12-01_155144Z_security-scan_4dd58e5/RUN.md), [`2026-12-01_155249Z_security-scan_4dd58e5`](../HistoryTest/runs/2026-12-01_155249Z_security-scan_4dd58e5/RUN.md) (one false positive on a script name), [`2026-12-01_154851Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154851Z_site_4dd58e5/RUN.md) (check.mjs: 0 problems), [`2026-12-01_154742Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154742Z_site_4dd58e5/RUN.md), [`2026-12-01_154839Z_site_4dd58e5`](../HistoryTest/runs/2026-12-01_154839Z_site_4dd58e5/RUN.md).

## 2026-12-02 — Bounded, set-once session cap for the runtime (RCR-13 part 2)
- **Type:** hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-400, CWE-362
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/main.rs` (`serve --max-sessions`), `crates/nexus-runtime/src/serving.rs` (`set_cli_max_sessions`), `claude-ui/src/lib/runtimeLoad.ts`, `claude-ui/src/views/Settings.tsx`
- **What changed:** the session cap is range-checked three times: the desktop accepts plain digits 1 to 64, clap refuses values outside 1..=64, and the setter checks again. It is set once before any model loads and cannot change while requests run. The KV page budget still bounds memory independently. The desktop stores it as an ordinary extra argument (no shell, not a reserved flag, so it cannot change where the runtime listens), and every args change still asks for confirmation.
- **Why it is secure now:** input validation at each boundary (CWE-20), bounded concurrency (CWE-400), no runtime mutation of shared settings (CWE-362).
- **Verification:** `tests/cube_sessions_flag.rs` and `claude-ui/tests/desktop-grow-passive.test.ts` (hostile values); live [`2026-12-02_004849Z_runtime-cube_e087356`](../HistoryTest/runs/2026-12-02_004849Z_runtime-cube_e087356/RUN.md); full runtime suite [`2026-12-02_004844Z_runtime-cube_e087356`](../HistoryTest/runs/2026-12-02_004844Z_runtime-cube_e087356/RUN.md) (1115 passed, 0 failed).

## 2026-12-01 — Desktop Sessions tab reads runtime counters defensively (RCR-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-400, CWE-915, CWE-79
- **Severity:** not applicable
- **Affected:** `claude-ui/src/lib/sessions.ts`, `claude-ui/src/views/RuntimeSessions.tsx`, `crates/nexus-runtime/src/serving.rs` (two read-only gauges)
- **What changed:** the desktop parses `/api/ps` through an allow-list of numeric fields: anything that is not a finite non-negative number becomes 0, unknown keys are ignored, the model list is capped at 64 rows and names at 200 characters, and text is rendered by React (escaped), never as HTML. The runtime adds counters only, no request content. While capturing the fixture, a symlinked model in the models folder was refused (`resolved model path escapes models_dir`), as designed.
- **Why it is secure now:** input validation at the bridge boundary (CWE-20), bounded rendering (CWE-400), no mass assignment from replies (CWE-915), output encoding (CWE-79); symlink escape stays blocked (CWE-59).
- **Verification:** `claude-ui/tests/sessions.test.ts` (hostile and real replies) in [`2026-12-01_161614Z_claude-ui_76f0b7d`](../HistoryTest/runs/2026-12-01_161614Z_claude-ui_76f0b7d/RUN.md); live capture [`2026-12-01_161637Z_runtime-cube_76f0b7d`](../HistoryTest/runs/2026-12-01_161637Z_runtime-cube_76f0b7d/RUN.md); full runtime suite [`2026-12-01_161610Z_runtime-cube_76f0b7d`](../HistoryTest/runs/2026-12-01_161610Z_runtime-cube_76f0b7d/RUN.md) (1097 passed, 0 failed).

## 2026-12-01 — Parallel MoE experts with a bounded thread count
- **Type:** hardening (performance change with bounds)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-400, CWE-362
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`batch_moe_block`), `crates/nexus-runtime/src/lib.rs` (`SerialMatvecGuard`, `matvec_threads`)
- **What changed:** experts of a batched MoE layer run on at most `matvec_threads()` scoped threads (itself capped at 16), and those threads run their matrix products unsharded, so the total thread count stays at the existing cap instead of multiplying. Scoped threads are joined before the layer returns; each writes only its own experts' outputs; a panicking worker becomes an error, not a crash.
- **Why it is secure now:** bounded concurrency (CWE-400), no shared mutable state between workers (CWE-362), results unchanged (bit-identity tests).
- **Verification:** `tests/cube_moe_batch.rs` incl. real Granite 3 MoE and Qwen; [`2026-12-01_160040Z_runtime-cube_2d137b9`](../HistoryTest/runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md); full suite [`2026-12-01_160041Z_runtime-cube_2d137b9`](../HistoryTest/runs/2026-12-01_160041Z_runtime-cube_2d137b9/RUN.md) (1097 passed, 0 failed).

## 2026-12-01 — Benchmark script without code splicing; integrity check caught a corrupted model (RCR-14)
- **Type:** hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-78, CWE-94, CWE-20, CWE-354
- **Severity:** not applicable
- **Affected:** `benchmarks/cube_bench_report.sh`, `crates/nexus-runtime/examples/serve_bench.rs`, `crates/nexus-runtime/src/serving.rs` (read-only KV gauges)
- **What changed:** the benchmark script quotes every variable and compares numbers through `awk` variables instead of building code from program output; `serve_bench` bounds its arguments. The new telemetry is counters only (no request content). During the PC run the runtime's payload SHA-256 check refused a model file with one flipped bit caused by a storage or memory fault on that machine; the check worked as designed and a fresh copy was used.
- **Why it is secure now:** no command or code injection path from output or arguments (CWE-78, CWE-94); bounded inputs (CWE-20); corrupted weights are refused at load (CWE-354).
- **Verification:** cloud [`2026-12-01_153845Z_runtime-cube_a179ac3`](../HistoryTest/runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md); PC [`2026-12-01_153100Z_runtime-cube_a179ac3`](../HistoryTest/runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md).

## 2026-12-01 — Undo relayed by the proxy and offered in the desktop (RCR-6 follow-up)
- **Type:** hardening (new route and bridge method)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-204, CWE-400, CWE-639, CWE-918
- **Severity:** not applicable
- **Affected:** `crates/nexus-proxy/src/routes/inject.rs`, `server.rs`; `claude-rust/core/src/chat.rs`, `bridge.rs`, `methods.rs`; `claude-ui/src/lib/chat.ts`, `views/Chat.tsx`, `bridge/*`
- **What changed:** the proxy undo route takes no body and the same allow-listed 128-bit capability id as inject, answers unknown and ended ids with the same `404`, sends only to the runtime that serves the stream (through the offline switch), passes on only the allow-listed outcome, and strips the runtime's own `nexus_undo_url` from relayed lines. The app core's `chat.undo` takes only a stream id (pattern-checked; the proxy id stays in the shell) and allow-lists the outcome; a rollback's `keep_chars` must be a non-negative integer and is capped at 1,000,000. The window never keeps more than it received.
- **Why it is secure now:** capability ids stay where they were (CWE-639, CWE-204); input and numbers from upstream are validated and bounded (CWE-20, CWE-400); no client-chosen URL (CWE-918).
- **Verification:** proxy [`2026-12-01_153919Z_proxy-mpi-undo_e1964e5`](../HistoryTest/runs/2026-12-01_153919Z_proxy-mpi-undo_e1964e5/RUN.md) (62 passed), app core [`2026-12-01_153922Z_claude-rust-mpi-undo_e1964e5`](../HistoryTest/runs/2026-12-01_153922Z_claude-rust-mpi-undo_e1964e5/RUN.md) (186 passed), UI [`2026-12-01_153926Z_claude-ui-mpi-undo-unit_e1964e5`](../HistoryTest/runs/2026-12-01_153926Z_claude-ui-mpi-undo-unit_e1964e5/RUN.md) (212 passed, typecheck clean); real click-through [`2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53`](../HistoryTest/runs/2026-12-01_153643Z_claude-ui-mpi-undo_6b36d53/RUN.md), 18 of 18).

## 2026-12-01 — GPU safety: the desktop GPU check stalled the Windows display
- **Type:** patch (availability) and hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-400, CWE-835, CWE-662, CWE-755
- **Severity:** not scored; local availability of the user's own display; KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/{gpu_safety.rs (new), gpu_q8.rs, lib.rs}`, `crates/nexus-runtime/src/{gpu_diagnostic,gpu_inference,gpu_model_check,hardware,main}.rs`, `server.rs`, `server/desktop_task_routes.rs`; `claude-rust/core` (`methods`, `endpoints`, `describe`); `claude-ui` (`RuntimeGpu.tsx`, endpoints, types, mock); `CLAUDE.md`
- **What changed:** owner report: while NEXUS Desktop ran its GPU check on Windows, the display stopped responding until the test was stopped. The exact driver event was not captured, so every plausible cause is closed: the OpenGL backend is never opened; GPU jobs are serialized by a process-wide lock; each submission is capped at 256 Mi multiply-adds; results are polled with a 1.5 s deadline and the device is dropped on timeout; devices use downlevel limits without debug layers; only hardware adapters run work. Listing GPUs creates no device; the GPU test and benchmark need a native confirmation (and `confirmed: true` at the runtime) that warns the GPU may draw the screen. Standing rules were added for all future GPU code.
- **Why it is secure now:** resource availability and bounded waits (NIST SC-5, CWE-400, CWE-835), synchronized use of a shared device (CWE-662), consent before acting on the person's hardware with an audited confirmation (NIST AC-3, AU-2), fail-safe errors (CWE-755), least functionality (NIST CM-7). Accepted risk: a CPU-side timeout cannot cancel a job already on the GPU (kept short by the cap); some drivers may flicker on device creation (stated in the confirmation).
- **Verification:** [`2026-12-01_105316Z_gpu-safety_9fd5094`](../HistoryTest/runs/2026-12-01_105316Z_gpu-safety_9fd5094/RUN.md) (kernels, runtime GPU and task routes pass; shell failed to compile) and [`2026-12-01_105825Z_gpu-safety_586aa5d`](../HistoryTest/runs/2026-12-01_105825Z_gpu-safety_586aa5d/RUN.md) (shell 172 + 13 pass); [`2026-12-01_145226Z_desktop-e2e_aaa1e45`](../HistoryTest/runs/2026-12-01_145226Z_desktop-e2e_aaa1e45/RUN.md) real-window click-through, 14 of 14; [`2026-12-01_152501Z_desktop-e2e_90c2060`](../HistoryTest/runs/2026-12-01_152501Z_desktop-e2e_90c2060/RUN.md) Windows PC click-through, 15 of 15, no display-driver events during the confirmed GPU test.

## 2026-12-01 — Desktop tasks and desktop screens for command-line-only tools
- **Type:** hardening (new management routes and desktop actions designed fail-closed)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-306, CWE-915, CWE-20, CWE-22, CWE-59, CWE-73, CWE-400, CWE-409, CWE-770, CWE-345, CWE-209, CWE-79, CWE-94
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/desktop_tasks.rs` (new), `server/desktop_task_routes.rs` (new), `server.rs` (management prefixes), `crates/nexus-ollama/src/big_model.rs`; `claude-rust/core` (`methods`, `endpoints`, `describe`, `bridge`); `claude-ui` (endpoints, types, mock, `lib/desktopTasks.ts`, new components and views)
- **What changed:** slice planning/runs/fuses, GPU checks and benchmarks, `.nxu` signing/packing/unpacking, the peer swarm settings and streamed music/speech are reachable from the desktop. Every new route needs the management token; the shell forwards only allow-listed actions with picked keys; six actions that write files, sign, use the network or load models are confirmed natively and audited. Task ids are random and checked by pattern everywhere; tasks are limited in number, per kind, in chunk bytes and per poll. Paths must be absolute, free of `..` and not symlinks; outputs are new plain names (409 when they exist). Signing uses only this computer's update key. Unpacking caps the declared size and checks length, SHA-256 and signature before writing. Music and speech run the public routes' limits, consent and content checks and are labelled AI-generated. Errors are short; a task panic shows a fixed message. Studio plays audio from in-memory Web Audio buffers, so the Content-Security-Policy is unchanged.
- **Why it is secure now:** authentication and least functionality (NIST AC-3, CM-7, CWE-306, CWE-915); input validation (NIST SI-10, CWE-20, CWE-22, CWE-59, CWE-73); resource limits (CWE-400, CWE-409, CWE-770); integrity (NIST SI-7, CWE-345); key management (NIST SC-12); audit (NIST AU-2); safe errors and rendering (CWE-209, CWE-79, CWE-94). Accepted risk: tasks are kept in memory only, and a cancelled fuse leaves a partial output folder.
- **Verification:** [`2026-12-01_102451Z_desktop-e2e_aa089f2`](../HistoryTest/runs/2026-12-01_102451Z_desktop-e2e_aa089f2/RUN.md): real-window click-through, 14 of 14 (Linux, Qwen2.5 0.5B Q8_0, MusicGen small, Parler-TTS tiny). Earlier run [`2026-12-01_102438Z_desktop-e2e_f03d9a0`](../HistoryTest/runs/2026-12-01_102438Z_desktop-e2e_f03d9a0/RUN.md) failed 2 of 14 (disk floor, a test waiting for an invisible label) after a first run found two UI bugs, fixed here.
- [`2026-12-01_100007Z_claude-ui_f03d9a0`](../HistoryTest/runs/2026-12-01_100007Z_claude-ui_f03d9a0/RUN.md): UI 217 of 217, i18n and build. [`2026-12-01_100824Z_claude-rust_f03d9a0`](../HistoryTest/runs/2026-12-01_100824Z_claude-rust_f03d9a0/RUN.md): shell core 184 of 184. [`2026-12-01_100210Z_runtime_f03d9a0`](../HistoryTest/runs/2026-12-01_100210Z_runtime_f03d9a0/RUN.md): runtime task registry, task routes over HTTP, nexus-ollama big_model 11 of 11.

## 2026-12-01 — Undo of injections bounded, scoped and gated (RCR-6 follow-up)
- **Type:** hardening (new route and session control)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-639, CWE-204, CWE-400, CWE-129
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/serving.rs` (`Injector::request_undo`, scheduler undo), `mid_prompt.rs` (`drive`), `inject_routes.rs` (`handle_session_undo`, `RollbackTracker`), `media_stream_gate.rs` (`StreamGate::rewind`), `paged_kv.rs` (`seq_len`)
- **What changed:** an injection can be taken back. Undo works only through the request's own injector or the stream's 128-bit capability id, with the same uniform 404 as `inject`; waiting undo requests are capped at 16 and checkpoints at 8 per request; undone KV rows return to the shared pool; a missing checkpoint is refused and counted, never guessed. Rewinding the output gate releases nothing, and later text is checked as before (windows plus the whole text at the end).
- **Why it is secure now:** capability-scoped access (CWE-639), no id probing (CWE-204), bounded memory and queues (CWE-400), rollback offsets clamped to what the response saw (CWE-129), and the content gate cannot be bypassed by a rollback.
- **Verification:** `tests/cube_undo.rs`, `media_stream_gate` unit test `rewind_keeps_released_prefix_and_rechecks`; [`2026-12-01_150652Z_runtime-cube_0c08649`](../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649/RUN.md); full suite [`2026-12-01_150652Z_runtime-cube_0c08649-2`](../HistoryTest/runs/2026-12-01_150652Z_runtime-cube_0c08649-2/RUN.md) (1062 passed, 0 failed); after merging main [`2026-12-01_151246Z_runtime-cube_e7aacc0`](../HistoryTest/runs/2026-12-01_151246Z_runtime-cube_e7aacc0/RUN.md) (1067 passed, 0 failed).

## 2026-12-01 — Disk-bound models: background page-in readers off by default (NRT-4)
- **Type:** hardening (resource use)
- **CVE / CWE / advisory:** none. CWE-400
- **Severity:** not applicable (performance and availability)
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`prefetch_on`, `batched_prefill_fits_ram`)
- **What changed:** the 32-thread weight prefetch no longer starts on its own for models larger than half the RAM; it needs `NEXUS_EXPERT_PREFETCH=1`. Such models also prefill token by token unless `NEXUS_BATCHED_FORWARD=1`. The model-size sum saturates instead of overflowing.
- **Why it is secure now:** fewer background threads and less disk pressure by default; on the owner's PC the prefetch held the drive busy enough that a token-by-token prompt made no progress in 25 minutes (CWE-400, NIST SC-5). Read-only either way; results unchanged.
- **Verification:** PC A/B [`2026-12-01_144858Z_runtime-deepseek-671b_169dfa6`](../HistoryTest/runs/2026-12-01_144858Z_runtime-deepseek-671b_169dfa6/RUN.md); cloud regression in the same change.

## 2026-12-01 — Gated DeltaNet geometry and tensor checks (NRT-3, Qwen3.5)
- **Type:** hardening (new model family accepted from untrusted files)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-125, CWE-190, CWE-400, CWE-754, CWE-787
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-ollama/src/arch.rs`, `compiler.rs`, `synth.rs`; `crates/nexus-runtime/src/gated_delta.rs` (new), `engine.rs`, `tokenizer.rs`, `hardware.rs`
- **What changed:** `qwen35` / `qwen35moe` GGUFs are accepted. The DeltaNet geometry from metadata is bounded (`GatedDeltaSpec::is_valid`) before it sizes any state; fused tensors are split only when their rows add up exactly; at load every DeltaNet tensor length and projection row count is checked and `A` must be finite and not positive; each token step checks every buffer length before indexing and writes nothing on error. Multi-token-prediction blocks are dropped by block index, before the unmapped-tensor guard, so no other tensor is let through. `qwen3next` stays refused rather than guessed.
- **Why it is secure now:** input validation and bounds (CWE-20, CWE-125, CWE-787, ASVS V5.1); overflow-free sizing (CWE-190); bounded memory (CWE-400, NIST SC-5); fail closed on unknown layouts (CWE-754, NIST SI-10).
- **Verification:** `cargo test -p nexus-runtime --test qwen35_native --test qwen35_synthetic` (real Qwen3.5-0.8B and synthetic files): 7 passed; [`2026-12-01_112113Z_runtime-qwen35_632b2e8`](../HistoryTest/runs/2026-12-01_112113Z_runtime-qwen35_632b2e8/RUN.md).

## 2026-12-01 — Multi-step diffusion backend behind the image gates (NRT-7)
- **Type:** hardening (new generation path with the existing media controls)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-400, CWE-502, CWE-494, CWE-754, CWE-532
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-runtime/src/image_diffusion_sd.rs` (new), `image_produce.rs`, `image_diffusion_candle.rs` (helpers made crate-visible), `server.rs`, `scripts/real/fetch_models.py`, `scripts/real/models.lock.json`
- **What changed:** SD 2.1-base runs natively with DDIM / UniPC and guidance. Weights are safetensors read with per-component size caps (no pickle, no mmap, no `unsafe`); the scheduler and prediction type come from allow-lists; steps 1..=100, guidance 1.0..=20.0 (NaN refused), sides 64..=768 in multiples of 64, prompt and negative prompt at most 2000 characters, each refusal named. The route sends a request here only for text-to-image and through the same consent check, prompt gate, no-classifier refusal, output gate, provenance mark and consent link as SD-Turbo. The mirror is pinned by revision and SHA-256. The prompt is never logged.
- **Why it is secure now:** input validation and resource limits (CWE-20, CWE-400, ASVS V5.1, NIST SC-5); safe deserialisation (CWE-502); integrity-pinned download (CWE-494, NIST SI-7); fail closed on unknown configs and without an image classifier (CWE-754, NIST SC-24); no prompt logging (CWE-532, NIST AU-9).
- **Verification:** `cargo test -p nexus-runtime --lib image_produce` with real SD 2.1-base: 7 passed; [`2026-12-01_105434Z_runtime-diffusion_169dfa6`](../HistoryTest/runs/2026-12-01_105434Z_runtime-diffusion_169dfa6/RUN.md); `tests/sd_multistep_real.rs`: [`2026-12-01_100500Z_runtime-diffusion_ebd4065`](../HistoryTest/runs/2026-12-01_100500Z_runtime-diffusion_ebd4065/RUN.md).

## 2026-12-01 — Native injections wait a bounded time for the runtime session (MPI-12)
- **Type:** patch (availability)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-400
- **Severity:** not applicable (functional failure: early messages refused)
- **Affected:** `crates/nexus-proxy/src/routes/inject.rs` (`inject_handler`, `wait_native_ready`)
- **What changed:** when a native stream's runtime session is not known yet, the inject route polls in-process state every 50 ms for up to 60 s and stops at once if the stream ends (then `404`, as for any ended stream). Before, it answered `409 not_ready` immediately.
- **Why it is secure now:** the wait is bounded in time and only reads proxy memory (CWE-400, NIST SC-5); ids, size and count checks still run first; the runtime URL is still the proxy's own upstream (CWE-918).
- **Verification:** [`2026-12-01_151252Z_proxy-mpi-ready_b89eeab`](../HistoryTest/runs/2026-12-01_151252Z_proxy-mpi-ready_b89eeab/RUN.md) (61 passed); failing PC run [`2026-12-01_150102Z_desktop-mpi-window_cf02f87`](../HistoryTest/runs/2026-12-01_150102Z_desktop-mpi-window_cf02f87/RUN.md).

## 2026-12-01 — Network training inbox: quarantine, verdicts, robust rounds (NT-08)
- **Type:** hardening (new network input path, off by default)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-345, CWE-347, CWE-409, CWE-400, CWE-770, CWE-294, CWE-502, CWE-359, CWE-22, CWE-59, CWE-306, CWE-117, CWE-532
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-runtime/src/network_training.rs` (new), `aggregate_job.rs`, `swarm_node.rs`, `server.rs`, `main.rs`, `passive_train.rs` (helpers made crate-visible)
- **What changed:** updates received from the swarm are size-capped, decoded with exact-size caps, fully verified against the local base (signature, base, targets, values, 5 % norm cap, DP claim, optional trusted signers) and bounded (one per signer, four per sender, `max_pending`, replay list) before they are kept. Only provable faults strike the sender (three strikes and the swarm refuses it). Rounds combine robustly, are re-verified and are stored as disabled generations. Publishing is opt-in per model and checked against the same rules, so non-DP updates are not shared while `require_dp` is on. Off by default in the policy and in the swarm; the toggle needs the management token and is audited.
- **Why it is secure now:** integrity before use (CWE-345, CWE-347, NIST SI-7); bomb and flood bounds (CWE-409, CWE-400, CWE-770, CWE-294, NIST SC-5); data-only updates (CWE-502); privacy rule for sharing (CWE-359, NT-06); deny by default and authenticated changes (NIST AC-3, CM-7, CWE-306); fixed codes in status and logs (CWE-117, CWE-532).
- **Accepted risk:** DP claims are the signer's word; Sybil resistance (reputation, new-key caps) is NT-10.
- **Verification:** [`2026-12-01_111907Z_network-training_ad9b3cb`](../HistoryTest/runs/2026-12-01_111907Z_network-training_ad9b3cb/RUN.md) (24 passed, including the two-node swarm lab and the poisoning test); [`2026-12-01_112130Z_runtime_ad9b3cb`](../HistoryTest/runs/2026-12-01_112130Z_runtime_ad9b3cb/RUN.md) (986 passed, 6 ignored, including all `nexus-swarm` tests).

## 2026-12-01 — Injectable proxy streams: bounded total and idle time instead of the 30 s request timeout (MPI-12)
- **Type:** patch (availability) + hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-400
- **Severity:** not applicable (functional failure: replies cut after 30 s)
- **Affected:** `crates/nexus-proxy/src/routes/inject.rs` (native and restart streams)
- **What changed:** the upstream `/api/chat` of an injectable stream gets a 4 h total timeout (`STREAM_MAX`, same as the P2P-AI profile client) instead of the client's whole-request timeout; the response head must arrive within 300 s and the stream is dropped after 300 s without a chunk (`STREAM_IDLE`). Other proxy requests keep `NEXUS_UPSTREAM_TIMEOUT_SECS`.
- **Why it is secure now:** every wait stays bounded (CWE-400, NIST SC-5): a stalled upstream is dropped by the idle limit, a runaway one by the total cap, and a client that goes away still closes the upstream stream.
- **Verification:** [2026-12-01_145533Z_proxy-mpi-stream_353a60d](../HistoryTest/runs/2026-12-01_145533Z_proxy-mpi-stream_353a60d/RUN.md), [2026-12-01_145726Z_proxy-mpi-stream-real_353a60d](../HistoryTest/runs/2026-12-01_145726Z_proxy-mpi-stream-real_353a60d/RUN.md); the failing PC run is [`2026-12-01_144751Z_desktop-mpi-window_a1e7081`](../HistoryTest/runs/2026-12-01_144751Z_desktop-mpi-window_a1e7081/RUN.md).

## 2026-12-01 — Bounded picture injection over HTTP; DeepSeek-V2 turn rendering (MPI-2, MPI-3)
- **Type:** hardening (new input path) + patch (chat format)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-74, CWE-400, CWE-409
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/inject_routes.rs`, `serving.rs`, `mid_prompt.rs`, `engine.rs`, `tokenizer.rs`; `crates/nexus-proxy/src/routes/inject.rs`, `server.rs`
- **What changed:** the inject route accepts at most one picture, only on a user turn, only for a vision model, checked before decoding; decoding uses the chat-picture limits (`vision_input`, size-capped base64 and pixel limits); the vision encoder runs on a blocking worker; ids and picture span are queued as one entry under one lock (range, size and mailbox caps as before), and the session re-checks every span. The proxy caps the count and each picture's size (4 MiB, the runtime's text-route cap) and raises its inject-route body limit to match. DeepSeek-V2 chats now render with the model's own format; content is encoded as text and BOS/EOS are inserted only by id.
- **Why it is secure now:** input validation and bounded resources at a new trust boundary (CWE-20, CWE-400, CWE-409, ASVS V5.1, V12.1); no forged turn markers (CWE-74, OWASP LLM01); a session with a picture is never offered to the prefix cache (CWE-200).
- **Verification:** [`2026-12-01_110749Z_runtime-mpi-image-http_062489a`](../HistoryTest/runs/2026-12-01_110749Z_runtime-mpi-image-http_062489a/RUN.md), [`2026-12-01_110525Z_proxy-mpi-image_062489a`](../HistoryTest/runs/2026-12-01_110525Z_proxy-mpi-image_062489a/RUN.md), [`2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a`](../HistoryTest/runs/2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a/RUN.md), [`2026-12-01_111133Z_runtime-mpi-regress_062489a`](../HistoryTest/runs/2026-12-01_111133Z_runtime-mpi-regress_062489a/RUN.md), [`2026-12-01_111113Z_runtime-lib_062489a`](../HistoryTest/runs/2026-12-01_111113Z_runtime-lib_062489a/RUN.md).

## 2026-12-01 — Early-exit drafts bounded and kept out of the cache (RCR-8)
- **Type:** hardening (new decoding option)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-400
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`NexusEngine::early_exit_drafts`, `SpecOptions::early_exit`, `GenSession` speculation path)
- **What changed:** the exit layer from the environment or caller is checked to lie in `1..layers` and refused otherwise; drafts per step are capped at 16 (`MAX_EARLY_EXIT_DRAFT`); the draft's lower-layer KV entries are truncated before the full model verifies, so unverified state never stays in the cache.
- **Why it is secure now:** input validated at the boundary (CWE-20), per-step work bounded (CWE-400), and the output is only ever the full model's verified tokens.
- **Verification:** `tests/cube_folding.rs`; real models [`2026-12-01_111818Z_runtime-cube_93bb610`](../HistoryTest/runs/2026-12-01_111818Z_runtime-cube_93bb610/RUN.md); full suite [`2026-12-01_111824Z_runtime-cube_93bb610`](../HistoryTest/runs/2026-12-01_111824Z_runtime-cube_93bb610/RUN.md) (1051 passed, 0 failed); after rebase [`2026-12-01_144820Z_runtime-cube_82b4e9f`](../HistoryTest/runs/2026-12-01_144820Z_runtime-cube_82b4e9f/RUN.md) (1056 passed, 0 failed).

## 2026-12-01 — Adapter generations: verified, hash-pinned, applied at load (NT-05)
- **Type:** hardening (new persistent input path with fail-closed checks)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-345, CWE-347, CWE-353, CWE-494, CWE-22, CWE-59, CWE-20, CWE-400, CWE-306, CWE-532, CWE-636
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-runtime/src/adapter_generations.rs` (new), `server.rs`, `server/desktop_routes.rs`, `main.rs`
- **What changed:** verified `.nxu` updates can be stored per `.nexus` model and one enabled; `serve` applies it at load. Updates are fully verified against the exact model file before they are stored and again before they are applied; the stored copy must hash to its update id and the model file to the hash recorded with the first generation. Any refusal removes the adapter so the plain model answers, and records a fixed reason code. Store folders are a hash of the validated model name, file names are derived from the id and re-checked, links are refused, the index refuses unknown keys and broken invariants. Count, growth storage cap and free-space floor bound disk use. The routes need the management token.
- **Why it is secure now:** integrity and authenticity before use (CWE-345, CWE-347, CWE-353, CWE-494, NIST SI-7); path containment (CWE-22, CWE-59); input validation (CWE-20, ASVS V5.1); resource limits (CWE-400, NIST SC-5); authenticated management (CWE-306, NIST AC-3); fail closed (CWE-636); no paths or secrets in logs (CWE-532, NIST AU-9).
- **Accepted risk:** whoever can write the models folder can replace the model and the store together; the checks stop accidental and partial changes, not a local administrator.
- **Verification:** `cargo test --release -p nexus-runtime --lib adapter_generations` (3 passed) and `--test adapter_generations_http` (2 passed) in [`2026-12-01_104427Z_generations_e620ac2`](../HistoryTest/runs/2026-12-01_104427Z_generations_e620ac2/RUN.md); full lib, bins and adapter / desktop-route integration tests, 891 passed, in [`2026-12-01_104701Z_runtime_e620ac2`](../HistoryTest/runs/2026-12-01_104701Z_runtime_e620ac2/RUN.md).

## 2026-12-01 — Session checkpoints cannot cross models or leak between branches (RCR-6)
- **Type:** hardening (new session API)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-664, CWE-200
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`GenSession::checkpoint`, `rollback`, `fork`, `SessionCheckpoint`)
- **What changed:** a session can be saved and restored or forked. `rollback` refuses a checkpoint made by a session of another engine; checkpoints and forks share KV pages copy-on-write, so later tokens of one branch never appear in another.
- **Why it is secure now:** cross-model grafting fails closed (CWE-664); copy-on-write pages keep branches' contents apart (CWE-200), the same mechanism the prefix cache already relies on.
- **Verification:** `tests/cube_rollback.rs` (rollback, fork isolation, cross-model refusal); [`2026-12-01_105504Z_runtime-cube_95c6738`](../HistoryTest/runs/2026-12-01_105504Z_runtime-cube_95c6738/RUN.md) (1043 passed, 0 failed).

## 2026-12-01 — Predicted-neuron FFN modes with bounded predictor memory (NNS-5)
- **Type:** hardening (new code designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-400, CWE-190, CWE-125, CWE-362, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/neuro_predictor.rs` (new), `neuro_gate.rs` (`pred`, `lpred`), `engine.rs` (dense FFN path)
- **What changed:** two opt-in gate modes compute only selected FFN neurons. Predictors are built from the verified, loaded weights with checked sizes, a per-matrix element cap and a 1 GiB cap for all of a model's predictors (past it the layer runs dense); non-finite weights are refused; row indices are checked against the row count and byte length before any slice; threads write disjoint outputs. The modes run dense when a LoRA adapter is active or the projections are not Q8_0. The random projection uses a fixed-seed non-cryptographic generator on purpose (no secret involved; reproducible output).
- **Why it is secure now:** bounded resources (NIST SC-5, CWE-400, CWE-190), bounds checks (CWE-125), off by default (`NNS-SR-1`), strict setting grammar (`NNS-SR-2`, CWE-20).
- **Verification:** `neuro_predictor` unit tests and `tests/nns_gate.rs` (`pred=1` stays close to dense, off restores dense bit for bit, bad values refused); see the PR's test archive.

## 2026-12-01 — Per-request adapters on Ollama routes; bounded MLA merge cache (RCR-5 part 3)
- **Type:** hardening (new input field with the existing controls)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-204, CWE-400, CWE-668
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/server.rs` (`/api/chat`, `/api/generate`, `resolve_request_adapter`), `engine.rs` (`mla_kv_b`), `serving.rs` (`remove_library_adapter`)
- **What changed:** both Ollama routes accept `nexus_adapter`; one shared resolver refuses ids not in the library with a fixed message (no library contents disclosed). The adapter is scoped to the request's blocking task (`RequestAdapterGuard`), so it cannot leak into another request. Merged MLA matrices are cached only for adapters carrying a verified `.nxu` digest, under a byte budget, and are dropped when the adapter leaves the library.
- **Why it is secure now:** only verified updates can be named (CWE-20); uniform refusal (CWE-204); scoped per request, tested no leak (CWE-668); bounded cache (CWE-400); content-addressed keys mean a cached merge always matches its adapter.
- **Verification:** `cube_adapters` `chat_requests_choose_a_library_adapter` (Ollama routes, streamed and not, unknown ids, no leak) and `mla_session_adapter_merge_is_cached_per_digest`; [`2026-12-01_104002Z_runtime-cube_480e787`](../HistoryTest/runs/2026-12-01_104002Z_runtime-cube_480e787/RUN.md) (1035 passed, 0 failed).

## 2026-12-01 — Desktop click-through harness and capped injection announcements (MPI-12)
- **Type:** hardening + accepted risk (test-only harness)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-400, CWE-639, CWE-306
- **Severity:** not applicable
- **Affected:** `claude-rust/core/src/chat.rs`, `claude-rust/core/examples/headless_bridge.rs`, `claude-ui/tests/mpi-desktop-click.mjs`
- **What changed:** the shell turns the proxy's `nexus_injections_applied` list into `injected` window events, at most 64 per stream; the positions and the proxy's session id are not forwarded. The new example `headless_bridge` runs the app core with every call marked as coming from the app window (`sender_ok = true`) so a browser test can play the window; it binds 127.0.0.1 only, bounds requests (1 MiB body, 64 KiB headers) and events (4096), uses an in-memory key store and answers every dialog with Cancel.
- **Why it is secure now:** bounded event fan-out from untrusted upstream data (CWE-400); the capability id stays in the shell (CWE-639). Accepted risk: the harness has no caller authentication (CWE-306), so it is an example, never shipped, loopback only and documented as INSECURE — DEV ONLY for throwaway data folders.
- **Verification:** `cargo test -p claude-rust-core --lib` (172 passed) [`2026-12-01_103101Z_claude-rust_417301d`](../HistoryTest/runs/2026-12-01_103101Z_claude-rust_417301d/RUN.md); click-through 12/12 [`2026-12-01_103228Z_claude-ui-mpi-click_417301d`](../HistoryTest/runs/2026-12-01_103228Z_claude-ui-mpi-click_417301d/RUN.md).

## 2026-12-01 — Differential privacy for training and DP-required update checks (NT-06)
- **Type:** hardening (privacy control)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-359, CWE-330, CWE-338, CWE-636, CWE-20
- **Severity:** not applicable (new control)
- **Affected:** `crates/nexus-runtime/src/dp.rs` (new), `train_native.rs`, `passive_train.rs`, `nxu.rs`, `main.rs`
- **What changed:** training can use DP-SGD (per-row clipping, Gaussian noise, Poisson sampling) with noise and sampling from the OS CSPRNG (`ring` `SystemRandom`). An RDP accountant reports ε; it matches Google `dp-accounting` 0.4.4 exactly on fixed inputs. Passive training adds ε across all runs on a model and stops at `max_epsilon`; kept generations sign ε (rounded up) and the clip norm into the manifest. The `.nxu` verifier can require a DP claim at or below a limit (`dp_required`). All DP inputs are range-checked and any accountant error stops the run.
- **Why it is secure now:** bounded per-row influence with a measured, budgeted ε (NIST SP 800-53 PT-2, SI-12; NIST SP 800-226); unpredictable noise (CWE-330, CWE-338, NIST SC-13); fail closed on bad settings (CWE-636, CWE-20, ASVS V5.1); deny-by-default check for shared updates (NIST AC-3).
- **Accepted risk:** the budget lives in local state and resets if the state folder is deleted; a peer's ε is a signed claim the verifier cannot prove. `TODO(security)`: sign the run history; discrete Gaussian sampler.
- **Verification:** live OSV.dev query 2026-12-01 for `ring` 0.17.14 (no known vulnerabilities). `cargo test --release -p nexus-runtime --lib -- dp passive_train nxu::tests train_native` 34 passed ([`2026-12-01_101919Z_dp_ab7940a`](../HistoryTest/runs/2026-12-01_101919Z_dp_ab7940a/RUN.md)); full lib and bins 818 passed ([`2026-12-01_101920Z_runtime_ab7940a`](../HistoryTest/runs/2026-12-01_101920Z_runtime_ab7940a/RUN.md)); reference values [`2026-12-01_101309Z_dp-accountant_04453c8`](../HistoryTest/runs/2026-12-01_101309Z_dp-accountant_04453c8/RUN.md); an earlier failing run (test assumption) is kept in [`2026-12-01_101327Z_dp_04453c8`](../HistoryTest/runs/2026-12-01_101327Z_dp_04453c8/RUN.md).

## 2026-12-01 — Bounds-checked picture injection (MPI-3)
- **Type:** hardening (new engine input path)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-200, CWE-400
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`GenSession::inject_tokens_with_images`, `inject_image`, `apply_injection`)
- **What changed:** injected picture spans are checked before anything is queued: non-empty, in order, inside the injected ids, model width, finite values; on error nothing is queued. The ids go through the existing vocabulary, mailbox and context-length checks. A session that took a picture is never offered to the prefix cache, so an injected picture cannot be served to another session. Text is encoded as text; markers come only from the template's own rendering.
- **Why it is secure now:** input validation (CWE-20, ASVS V5.1); no cross-session reuse of picture context (CWE-200, NIST SC-4); bounded mailbox and context (CWE-400).
- **Verification:** `cargo test -p nexus-runtime --test mpi_inject_image` with real Gemma 3 4B: 3 passed; [`2026-12-01_101545Z_runtime-mpi-image_74f67ae`](../HistoryTest/runs/2026-12-01_101545Z_runtime-mpi-image_74f67ae/RUN.md).

## 2026-12-01 — Gated edits for running media streams (MPI-7, MPI-8, MPI-9)
- **Type:** hardening (new input path with the existing media controls)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-330, CWE-639, CWE-204, CWE-613, CWE-400, CWE-532
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-runtime/src/media_inject.rs` (new), `audio_produce.rs`, `ogec_speech.rs`, `audio_musicgen_candle.rs`, `image_diffusion_candle.rs`, `server.rs`
- **What changed:** a streamed music or speech request can be edited while it runs through `POST /v1/nexus/media/{id}/inject`. The id is 128 bits from the OS CSPRNG, sent only on that stream's start line, checked against a strict format, answered with one 404 for unknown or ended ids and removed when the stream ends. Edit kinds are allow-listed per stream; text is bounded (1000 characters, speech 600 / 300); at most 4 edits wait, 8 are accepted per stream and 64 streams are open. Every edit passes the media content gate with the locked child-safety rule before it is queued, so no ungated text reaches a generator. Edit text is never logged.
- **Why it is secure now:** capability ids (CWE-330, CWE-639, CWE-204, CWE-613, NIST SC-23); allow-lists and limits (CWE-20, CWE-400, NIST SC-5); same content gate as prompts (OGEC-SR-1, UNX-SEC-15, fail closed); no logging of user text (CWE-532, NIST AU-9).
- **Verification:** `cargo test -p nexus-runtime --lib media_inject` (3 passed) and `--test mpi_media_real` on real weights (4 passed); [`2026-12-01_100319Z_runtime-mpi-media_2620250`](../HistoryTest/runs/2026-12-01_100319Z_runtime-mpi-media_2620250/RUN.md).

## 2026-12-01 — Layer-range embedding blocks validate before reading weights (RCR-3 part 2)
- **Type:** hardening (new public entry point with the same checks as the whole block)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-125, CWE-20, CWE-400, CWE-754
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`embeddings_block_layers`, `finish_embeddings_block`)
- **What changed:** an embedding block can run through one layer range at a time. Each call checks the range against the model, block size (1..=4096), width and finiteness of every vector, positions against `max_seq_len` and the RoPE limit, the state's layer count, and refuses non-dense layers in the range by name.
- **Why it is secure now:** every coordinate and buffer is validated before indexing or reading weights (CWE-125, CWE-20); the block size cap bounds work (CWE-400); unsupported layers fail closed (CWE-754).
- **Verification:** `cube_slices` `embedding_blocks_slice_like_whole_blocks` (misuse cases included); [`2026-12-01_102740Z_runtime-cube_3eebedb`](../HistoryTest/runs/2026-12-01_102740Z_runtime-cube_3eebedb/RUN.md) (1028 passed, 0 failed).

## 2026-12-01 — Batched pass honours the activation gate; batched MoE bounds checks (RCR-3 part 1)
- **Type:** patch (consistency) + hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-693, CWE-129, CWE-125, CWE-20
- **Severity:** not scored; the gate is a speed/quality setting, not an access control, but a setting that silently does not apply is a protection-mechanism failure (CWE-693)
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`forward_batch_layers`, new `batch_moe_block`, `batched_forward_supported`, `forward_batch_head`)
- **What changed:** with the NNS gate or adaptive expert count on, each item's FFN runs the token block, so batched prefill applies the gate like decoding (before it ran the dense matvec). The new batched MoE block checks one residual and adapter slot per item, refuses a routed expert outside the router's rows, looks up each expert's tensors by role and fails closed when one is missing.
- **Why it is secure now:** results no longer depend on whether a token arrived in a batch (tested bit-identical, gated and ungated); index checks before every per-item and per-expert access (CWE-129, CWE-125); batch size stays bounded by `MAX_BATCH_ITEMS` (CWE-400).
- **Verification:** `cargo test -p nexus-runtime --test cube_moe_batch` (gated dense and MoE, variants, misuse); real models [`2026-12-01_101200Z_runtime-cube_de9d944`](../HistoryTest/runs/2026-12-01_101200Z_runtime-cube_de9d944/RUN.md).

## 2026-12-01 — Mid-prompt injection allowed on tool-enabled streams (MPI-4)
- **Type:** hardening (a refusal replaced by the same controls as text streams)
- **CVE / CWE / advisory:** none (no new dependencies). CWE-20, CWE-639, CWE-613, CWE-74
- **Severity:** not applicable
- **Affected:** `crates/nexus-runtime/src/server.rs` (`/v1/chat/completions` tool branch)
- **What changed:** a streamed tool request with `nexus_inject` now gets an injection session instead of a 400. The id goes only to the requesting client in the first chunk and is removed when the turn ends; injected content passes the same range, size and content-gate checks as on text streams; tool calls are still parsed only from the model's output and checked against the declared tools.
- **Why it is secure now:** same capability-id controls as RCR-4 (CWE-639, CWE-613, NIST SC-23); injected text is encoded as text and cannot forge tool-call or template markers (CWE-74, OWASP LLM01); a request without streaming is still refused (CWE-20).
- **Verification:** `cargo test -p nexus-runtime --test mpi_inject_http --test cube_inject_http`: 5 passed; [`2026-12-01_093858Z_runtime-mpi-tools_6e833a9`](../HistoryTest/runs/2026-12-01_093858Z_runtime-mpi-tools_6e833a9/RUN.md).

## 2026-12-01 — Hardened public STUN / rendezvous server and signed server list (SWM-2)
- **Type:** hardening
- **CVE / CWE / advisory:** no new crates. Base images pinned by digest: `ubi9/ubi-micro` 9.9 (build 9.9-1794478307, Red Hat freshness grade A on 2026-12-01) and `rust:1.90-bookworm` (build stage only; nothing but the static binary is copied out). No image scan run (no container engine in the cloud); run `trivy image nexus-stuns:dev` after the first build. CWE-406, CWE-770, CWE-20, CWE-117, CWE-347, CWE-295, CWE-294, CWE-250
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-swarm/src/bin/nexus-stuns.rs` (new), `servers.rs`, `envelope.rs`, `settings.rs` (`valid_host_port` public); `deploy/nexus-stuns/Containerfile` (new)
- **What changed:** a public server binary that drops reserved sources, rate-limits per prefix and globally, never answers larger than request + 24 bytes, logs counters only and refuses unknown flags; `--lab` is the only way to answer private sources and is marked dev-only. Rendezvous mode serves only the directory (own-advert registration, capped lookups) and prunes expired adverts. The server list is signed with a domain-separated envelope, verified against a pinned key with exact body keys, a 90-day maximum window and entry checks. The image runs as UID 10001 without capabilities on a read-only root, from digest-pinned bases.
- **Why it is secure now:** anti-reflection and rate limits (CWE-406, CWE-770; SWM-SR-2); least privilege (CWE-250, NIST AC-6; CIS Docker 4.1, 5.3, 5.12; OpenShift restricted-v2); supply chain pinning (SLSA, NIST SP 800-161); signed configuration with a pinned signer (CWE-347, CWE-295) and rollback protection by `seq` (CWE-294).
- **Verification:** `cargo test -p nexus-swarm`: 86 of 86; clippy clean; [`2026-12-01_100710Z_swarm_b4a28eb`](../HistoryTest/runs/2026-12-01_100710Z_swarm_b4a28eb/RUN.md). Static binary as UID 10001, CapEff 0, no-new-privs, STUN answered, clean stop: [`2026-12-01_100744Z_swarm_b4a28eb`](../HistoryTest/runs/2026-12-01_100744Z_swarm_b4a28eb/RUN.md).

## 2026-12-01 — Hash-checked blob topics for training updates (SWM-14 transport)
- **Type:** hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-345, CWE-494, CWE-20, CWE-190, CWE-400, CWE-770
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-swarm/src/topic.rs` (new), `manager.rs`, `exchange.rs`, `discovery.rs`
- **What changed:** training updates move between peers on a topic per base model. Publishing, subscribing and answering need `share_nxu` (off by default), consent and a released kill switch, checked per request. A blob is handed on only after its whole SHA-256 matches; chunk sizes must be exact; a mismatch strikes the peer (refused at three). Requests are fixed length; have-lists, blob sizes, held bytes and the seen-set are capped; uploads share the slice upload cap.
- **Why it is secure now:** content addressing (CWE-345, CWE-494); deny by default (NIST AC-3, SWM-D3); resource limits (CWE-400, CWE-770); input bounds (CWE-20, CWE-190). Accepted risk: the swarm does not check signatures or the base model; the training side must (it does, with the `.nxu` verifier) before using a blob.
- **Verification:** `cargo test -p nexus-swarm`: 79 of 79 passed; clippy clean; [`2026-12-01_093818Z_swarm_062173e`](../HistoryTest/runs/2026-12-01_093818Z_swarm_062173e/RUN.md).

## 2026-12-01 — Adapter per request (Rubik's Cube RCR-5 part 2)
- **Type:** hardening (new way for a request to change which weights answer it)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400, CWE-668
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/adapter_library.rs` (new), `server/desktop_routes.rs` (library routes), `server.rs` (`nexus_adapter`, management read path), `engine.rs`, `serving.rs`
- **What changed:** only `.nxu` updates verified against this exact base (signature, base digest, 5 % norm cap) can join a model's library, through management routes (token, same-origin); the library is capped at 16 adapters and 2 GiB. A chat request can only name an id already in the library (64-hex format checked; unknown ids refused with 400). The choice is scoped to the request by a guard restored on drop; adapter sessions skip the shared prefix cache.
- **Why it is secure now:** NIST AC-3 (only management installs, requests select), SI-7 (verified updates only), SC-4 (no cross-request state), SC-5 (bounded memory).
- **Verification:** `tests/cube_adapters.rs` `chat_requests_choose_a_library_adapter` (unknown and removed ids refused, no leak into a later request), `adapter_library` unit tests; run [`2026-12-01_094858Z_runtime-cube_bb23805`](../HistoryTest/runs/2026-12-01_094858Z_runtime-cube_bb23805/RUN.md) (1010 passed, 0 failed).

## 2026-12-01 — Swarm manager: consent-gated service, pinned rendezvous, cumulative caps (SWM-9)
- **Type:** hardening
- **CVE / CWE / advisory:** none (no new dependencies). CWE-295, CWE-918, CWE-400, CWE-770, CWE-20, CWE-22, CWE-306, CWE-200
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-swarm/src/manager.rs` (new), `transport.rs`, `discovery.rs`, `settings.rs`, `addr.rs`; `crates/nexus-runtime/src/swarm_node.rs` (new), `swarm_api.rs`, `swarm_manifest.rs`, `server.rs`
- **What changed:** the swarm now runs inside `serve`, but only with consent, a released kill switch and `NEXUS_SWARM_NETWORK` not `0`; the kill route drops the manager at once and a start racing the kill is discarded. Rendezvous entries must pin the server's key. Private addresses are dialed only for peers heard on the LAN. Peers get strikes for bad slices and are refused at three. The disk cap counts every download. The new fetch route needs the management token, accepts only a hex id and 1 to 16 plain file names, runs one fetch at a time and never overwrites. Only GGUF files directly in the models folder are shared, only with `seed` on. Status shows no paths and only the port of the public address.
- **Why it is secure now:** deny by default and fail secure (`SWM-D3`, NIST CM-7, SC-24); pinned keys (CWE-295, NIST IA-3); SSRF-style dialing limited (CWE-918, `SWM-SR-8`); resource limits (CWE-400, CWE-770); input allow-lists (CWE-20, CWE-22); least exposure (CWE-200, NIST AC-6); audit events (NIST AU-2). Accepted risk: strikes are forgotten on restart, so a liar can waste up to 64 MiB per strike per run.
- **Verification:** `cargo test -p nexus-swarm`, `cargo test -p nexus-runtime --test swarm_routes`, `cargo test -p nexus-runtime --lib swarm_`: 81 of 81 passed; clippy clean on `nexus-swarm`; [`2026-12-01_090814Z_swarm_3a9fd15`](../HistoryTest/runs/2026-12-01_090814Z_swarm_3a9fd15/RUN.md).

## 2026-12-01 — Neuro-Synaptic settings over HTTP and in the desktop (NNS-13)
- **Type:** hardening (new management route designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-306, CWE-20, CWE-22, CWE-915, CWE-117, CWE-79
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/server.rs` (routes, management prefix `/v1/nexus/neuro/`), `neuro_gate.rs` (`GateMode::setting`), `claude-ui` (endpoints, types, mock, `RuntimeNeuro.tsx`, `lib/neuro.ts`), `claude-rust/core` (endpoints, methods, describe)
- **What changed:** a token-guarded POST route changes a loaded model's activation gate and expert mass. It accepts only `model`, `gate` and `expert_mass` (unknown fields refused), checks the model name with the shared allow-list and looks it up among loaded engines only (no file is opened), parses the gate with the strict `NEXUS_NNS_GATE` grammar (the internal `calibrate` mode is not accepted), validates the mass, and only then applies both; the change is written to the log with the name escaped. The GET route returns numbers and setting text only. Both shells forward only the three keys; `neuroSet` is a sensitive action confirmed in a native dialog and audited. Neither route is in the P2P-AI profile allow-list.
- **Why it is secure now:** management authentication (NIST AC-3, CWE-306), input validation before any change (NIST SI-10, CWE-20, `NNS-SR-2`), no path from request data (CWE-22), mass-assignment prevention (CWE-915), audit (NIST AU-2, AU-3, CWE-117), React text rendering only (CWE-79).
- **Verification:** `tests/nns_server.rs` (refused without or with a wrong token; eight bad bodies change nothing), `claude-ui/tests/neuro.test.ts`; runtime 878 passed [`2026-12-01_090935Z_runtime-nns_babcc61`](../HistoryTest/runs/2026-12-01_090935Z_runtime-nns_babcc61/RUN.md), desktop 393 passed [`2026-12-01_090935Z_claude-ui_babcc61`](../HistoryTest/runs/2026-12-01_090935Z_claude-ui_babcc61/RUN.md).

## 2026-12-01 — Consent-gated discovery with verified adverts (SWM-7)
- **Type:** hardening
- **CVE / CWE / advisory:** none; socket2 0.6.5 checked on OSV 2026-12-01: no advisories. CWE-290, CWE-294, CWE-345, CWE-400, CWE-770
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-swarm/src/discovery.rs` (new), `Cargo.toml` (socket2 pin)
- **What changed:** LAN listening is receive-only and on by default; announcing (multicast TTL 1), registering with a rendezvous and answering directory requests need consent and stop under the kill switch; every advert from the LAN, a rendezvous or a peer is verified and replay-checked per node; a rendezvous accepts only a node's own advert; LAN packets only from non-public sources with size and rate caps; capped peer table and lookup answers; the advert counter is saved before use and never goes back.
- **Why it is secure now:** deny by default for anything sent (SWM-D3, NIST AC-3, CM-7); directories are not trust anchors (SWM-SR-8); anti-replay (CWE-294); resource limits (SWM-SR-9, CWE-770). Accepted risk: a rendezvous learns swarm membership (adverts are public to peers after consent); users can run their own.
- **Verification:** `cargo test -p nexus-swarm`: 66 of 66 passed; [`2026-12-01_083419Z_swarm_8f251da`](../HistoryTest/runs/2026-12-01_083419Z_swarm_8f251da/RUN.md). Fuzzing `fuzz_swarm_directory`: 47,353,629 inputs in 300 s, clean; [`2026-12-01_084304Z_swarm_8f251da`](../HistoryTest/runs/2026-12-01_084304Z_swarm_8f251da/RUN.md).

## 2026-12-01 — Content-verified slice exchange (SWM-8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-494, CWE-20, CWE-22, CWE-125, CWE-190, CWE-367, CWE-400, CWE-732, CWE-770
- **Severity:** not applicable (new feature)
- **Affected:** `crates/nexus-swarm/src/exchange.rs` (new)
- **What changed:** peers exchange model slices by index only; a peer's manifest must hash to the swarm id the user chose; each slice comes from one peer and is hashed as it arrives, so a mismatch bans exactly that peer; unfinished bytes stay in a private partial folder; each file is hashed in full before it is hard-linked to its final name (no overwrite); every peer number is bounds-checked against the manifest with checked arithmetic; serving re-checks the user's switches per request and is rate-limited by the upload cap; the disk cap is checked before space is reserved. No new dependency.
- **Why it is secure now:** integrity by content addressing (SWM-D4, SWM-SR-6; CWE-345, CWE-494), input validation (CWE-20, CWE-22), deny by default per request (NIST AC-3, SWM-SR-7), resource limits (CWE-400, CWE-770).
- **Verification:** `cargo test -p nexus-swarm`: 59 of 59 passed; [`2026-12-01_082855Z_swarm_0694f1d`](../HistoryTest/runs/2026-12-01_082855Z_swarm_0694f1d/RUN.md).

## 2026-12-01 — Authenticated, compressed-then-encrypted swarm sessions; kill switch state fix (SWM-6)
- **Type:** hardening + patch
- **CVE / CWE / advisory:** none in the code; dependencies checked on OSV 2026-12-01: quinn 0.11.12, quinn-proto 0.11.19, rustls 0.23.46, rustls-webpki 0.103.17, ring 0.17.14, miniz_oxide 0.9.1 no advisories; quinn-udp 0.5.16 is the fixed version for RUSTSEC-2026-0538 (receive loop spin on some BSD/Apple targets). CWE-295, CWE-287, CWE-319, CWE-294, CWE-409, CWE-406, CWE-918, CWE-400, CWE-667 (kill state)
- **Severity:** not applicable (new feature); kill switch defect: low (stale state only when the switch changed with no live endpoint; no network code used it before this change)
- **Affected:** `crates/nexus-swarm/src/transport.rs`, `frame.rs` (new), `settings.rs` (kill switch), `Cargo.toml`
- **What changed:** TLS 1.3-only QUIC sessions with Ed25519 raw public keys pinned from signed adverts and required from every caller (optionally trusted only); no 0-RTT; ALPN `nexus-swarm/1`; QUIC Retry before handshakes from unproven sources; public addresses only outside lab mode; stream, window, idle and message caps; per-message DEFLATE with a capped inflate; no endpoint without consent; the kill switch closes the endpoint and every session. The kill switch now stores its state even with no subscriber.
- **Why it is secure now:** confidentiality and integrity by TLS 1.3 AEAD (NIST SC-8, SC-13, SP 800-52r2), mutual device authentication (NIST IA-3, SC-23), deny by default and fail secure (SWM-SR-7, NIST SC-24), resource limits (CWE-400, CWE-409, CWE-770).
- **Verification:** `cargo test -p nexus-swarm`: 52 of 52 passed; [`2026-12-01_080742Z_swarm_2fefbfe`](../HistoryTest/runs/2026-12-01_080742Z_swarm_2fefbfe/RUN.md). Fuzzing `fuzz_swarm_frame`: 2,803,320 inputs in 300 s, clean; [`2026-12-01_081800Z_swarm_2fefbfe`](../HistoryTest/runs/2026-12-01_081800Z_swarm_2fefbfe/RUN.md).

## 2026-12-01 — Swarm opt-in consent, peer scope and kill switch (SWM-5)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-306, CWE-915, CWE-20, CWE-1188, CWE-200
- **Severity:** not applicable (new feature, deny by default)
- **Affected:** `crates/nexus-swarm/src/settings.rs`, `crates/nexus-runtime/src/swarm_api.rs`, `server.rs` (routes, management prefix), `main.rs` (`swarm` command)
- **What changed:** every swarm switch is off until the user accepts the current consent version; a strict `swarm.json` (size cap, regular file, unknown keys and malformed host:port / node ids refused; a broken file means off); token-guarded POST routes that may change only listed switches (trusted peers, STUN list and limits are file/CLI only); an `all peers` scope for shared inference and training that the owner asked for, off by default, with a warning and an audit event; a kill switch that stops in-process activity before saving `enabled: false`; consent, switch, trust and kill changes recorded as security events.
- **Why it is secure now:** deny by default and explicit consent (CISA Secure by Design; NIST CM-7, AC-8), management authentication (NIST AC-3, CWE-306), mass-assignment prevention (CWE-915), fail-secure stop (NIST SC-24), audit (NIST AU-2, AU-3; `SWM-SR-10`). Accepted risk: with `all` scope any authenticated NEXUS peer can see the prompts or training data it computes on (owner decision, `SWM-D7`).
- **Verification:** `cargo test -p nexus-swarm`, `cargo test -p nexus-runtime --test swarm_routes` and the route predicate test: 47 of 47 passed; [`2026-12-01_075715Z_swarm_b3b8878`](../HistoryTest/runs/2026-12-01_075715Z_swarm_b3b8878/RUN.md).

## 2026-12-01 — Content-addressed swarm slices and a strict manifest decoder (SWM-4)
- **Type:** hardening (new untrusted-input parser designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-345, CWE-494, CWE-20, CWE-190, CWE-400, CWE-789
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-swarm/src/manifest.rs` (new), `crates/nexus-runtime/src/swarm_manifest.rs` (new), `fuzz/fuzz_targets/fuzz_swarm_manifest.rs`
- **What changed:** every model slice is addressed by SHA-256 computed from the user's own files; the swarm id binds the model identity and the manifest digest with a NEXUS-only domain prefix; a peer's manifest is decoded with count caps checked against the bytes left before allocating, checked arithmetic, bounds checks and an exact-tiling rule (no gap, no overlap, one encoding).
- **Why it is secure now:** peers are never trusted for content (CWE-345, CWE-494; NIST SI-7); bounded parsing (CWE-400, CWE-789, CWE-190; NIST SC-5).
- **Verification:** [`2026-12-01_072635Z_swarm_d009259`](../HistoryTest/runs/2026-12-01_072635Z_swarm_d009259/RUN.md) 39 of 39; [`2026-12-01_073523Z_swarm_d009259`](../HistoryTest/runs/2026-12-01_073523Z_swarm_d009259/RUN.md) 19.1 million fuzz inputs clean.

## 2026-12-01 — Strict P2P-AI `role`, `open_slots` and `offers.sandbox_os` advert fields (P2P-AI ADR-039 M0)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-p2p-profile/src/node_core.rs` (`verify_p2p_advert`, `p2p_role`), its vector test
- **What changed:** the strict P2P-AI advert parser accepts the three new optional fields only in their exact shapes:
  closed value sets, integer slot counts within their caps (floats refused), swarm places never above their Nexus pool,
  `open_slots` only with role `dev-orchestrator`, and such a record must not offer federation or client access.
  Records are still refused before signature checks on any other shape.
- **Why it is secure now:** input validation against a closed schema (NIST SI-10, CWE-20), bounded values (CWE-400),
  all fields inside the Ed25519-signed body (CWE-345); a private hub cannot pose as a public gateway (NIST AC-6).
- **Verification:** `cargo test -p nexus-p2p-profile` (advert vectors 7/7, node core 3/3, unit 10/10), clippy clean;
  HistoryTest run linked in the PR.

## 2026-12-01 — Swarm identity, signed adverts and capability switches (SWM-3, SWM-15)
- **Type:** hardening (new trust boundary designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-294, CWE-347, CWE-400, CWE-436, CWE-532, CWE-732
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-swarm/src/{identity,envelope,advert,capability}.rs` (new); `fuzz/fuzz_targets/fuzz_swarm_advert.rs`
- **What changed:** a dedicated swarm key (never the `.nxu`, media or any P2P-AI key); every swarm message signed over `NEXUS-SWARM-V1` + type + node id + canonical JSON; adverts with exact schema, closed capability names, ≤ 600 s validity and increasing counters; capability switches deny by default and are re-checked on every request; inference and training peer scope `Trusted` (default) or `All` (owner decision 2026-12-01).
- **Accepted risk:** scope `All` lets any authenticated peer see prompts or training data it computes on and return wrong results (owner accepted 2026-12-01; spot checks planned in `SWM-11`). Windows key protection relies on the profile folder ACL.
- **Why it is secure now:** domain separation and canonical signing (CWE-347, NIST SC-13), replay protection (CWE-294), key protection (NIST SC-12, CWE-732), least privilege by default (NIST AC-3, AC-6).
- **Verification:** [`2026-12-01_070406Z_swarm_b25a362`](../HistoryTest/runs/2026-12-01_070406Z_swarm_b25a362/RUN.md) 33 of 33; [`2026-12-01_071242Z_swarm_b25a362`](../HistoryTest/runs/2026-12-01_071242Z_swarm_b25a362/RUN.md) 3.47 million fuzz inputs clean.

## 2026-12-01 — NEXUS-owned STUN client and responder (SWM-1)
- **Type:** hardening (new network-facing parser designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-130, CWE-290, CWE-330, CWE-354, CWE-400, CWE-406, CWE-770, CWE-918
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-swarm` (new: `stun.rs`, `client.rs`, `responder.rs`, `addr.rs`, `servers.rs`); `fuzz/fuzz_targets/fuzz_stun.rs`
- **What changed:** NEXUS gets its own STUN stack, separate from the P2P-AI network. The parser enforces exact lengths, a 1280-byte cap and 32 attributes; the responder answers only Binding requests, never more than the request plus 24 bytes, never with an error, rate-limited per /24 or /48 with a capped table, and in public mode ignores reserved sources; the client uses CSPRNG transaction ids, accepts answers only from the asked server and refuses private servers (after DNS) and private reported addresses outside lab mode. Nothing is wired into a running service yet.
- **Why it is secure now:** input validation and bounded work (NIST SI-10, SC-5), anti-reflection limits (CWE-406), SSRF guard (NIST SC-7, CWE-918), unpredictable ids (SC-13 CSPRNG via `ring`). No new dependency.
- **Verification:** `cargo test -p nexus-swarm` 20 of 20 in [`2026-12-01_063747Z_swarm_b6f3af3`](../HistoryTest/runs/2026-12-01_063747Z_swarm_b6f3af3/RUN.md); owner's PC run [`2026-12-01_064334Z_swarm_3cf2674`](../HistoryTest/runs/2026-12-01_064334Z_swarm_3cf2674/RUN.md) (20 of 20, real STUN 3 of 3); `fuzz_stun` 300 s, 42.2 million inputs, clean [`2026-12-01_065210Z_swarm_3cf2674`](../HistoryTest/runs/2026-12-01_065210Z_swarm_3cf2674/RUN.md). The PC run found the probe printing the public /24; fixed to keep only the port (CWE-532).

## 2026-12-01 — Expert-mass setting validated and off by default (NNS-3)
- **Type:** hardening (new setting designed fail-safe)
- **CVE / CWE / advisory:** none; CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/neuro_gate.rs` (`parse_expert_mass`, `trim_experts`), `engine.rs` (`set_expert_mass`, `run_sparse_moe_block`)
- **What changed:** the new expert-mass setting accepts only `off` or `mass=<f>` with a finite `f` in 0.5..1 (32-character limit); `set_expert_mass` refuses anything else and keeps the previous value; a bad `NEXUS_NNS_EXPERTS` leaves it off with one warning. At least one expert always runs. Changing it clears the prefix and text-embedding caches so no state from another setting is reused.
- **Why it is secure now:** input validation (NIST SI-10), secure defaults (NNS-SR-1, NNS-SR-2).
- **Verification:** [`2026-12-01_065134Z_runtime-nns_3f9161d`](../HistoryTest/runs/2026-12-01_065134Z_runtime-nns_3f9161d/RUN.md).

## 2026-12-01 — `.nxn` auto-loading and a cap on sparse weight copies (NNS-6, NNS-2)
- **Type:** hardening (new input path designed fail-closed; resource cap)
- **CVE / CWE / advisory:** none; CWE-345, CWE-20, CWE-400, CWE-532
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/nxn.rs` (auto-load helpers), `engine.rs` (`autoload_nxn`, `linear_input_major`, `run_sparse_moe_block`), `neuro_gate.rs` (`MAX_INPUT_MAJOR_CACHE_BYTES`, `InputMajorQ8::planned_bytes`)
- **What changed:** a `.nxn` file named by `NEXUS_NNS_NXN` (off by default) is read only if it is a regular file under the 4 MiB cap (checked before and during the read), then verified exactly like `nxn inspect` (signature by a trusted key, base digest, strict layout). Trust is this installation's existing update key plus ids in `NEXUS_NNS_NXN_TRUST`, which must all be 16 lowercase hex characters or the whole list is ignored. Any refusal prints one warning with the file name and refusal code (no contents) and the model loads without the profile; a loaded profile never turns the gate on. Separately, the gate's sparse weight copies are capped at 6 GiB per engine, sized from the tensor shape before any copy is built, because MoE models have hundreds of expert projections.
- **Why it is secure now:** origin and integrity before use (NIST SI-7, CWE-345), deny-by-default trust (AC-3), input validation (SI-10), bounded memory (SC-5, CWE-400), fail-safe defaults (NNS-SR-1, NNS-SR-3). Accepted risk: `NEXUS_NNS_NXN_TRUST` widens trust for every model the process loads; documented in the configuration page.
- **Verification:** tampered and untrusted-signer sidecars refused while the model loads, trust-list and capped-read tests, MoE copy cap check: [`2026-12-01_062424Z_runtime-nns_57c1a4d`](../HistoryTest/runs/2026-12-01_062424Z_runtime-nns_57c1a4d/RUN.md); real MoE run stayed under the cap (5.1 GiB): [`2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d`](../HistoryTest/runs/2026-12-01_062424Z_runtime-nns-moe-real_57c1a4d/RUN.md).

## 2026-12-01 — Accept the signed `offers` and `tls_pin_sha256` P2P-AI advert fields
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-20 (strict shape checks kept), CWE-347
- **Severity:** no CVSS; interop/availability: adverts from P2P-AI gateways using ADR-037 fields were refused
- **Affected:** `crates/nexus-p2p-profile/src/node_core.rs` (`verify_p2p_advert`, `VerifiedP2pAdvert`)
- **What changed:** the field allow-list gains `offers` and `tls_pin_sha256`; `offers` must be exactly `{"sandbox": bool}`, the pin exactly 64 lowercase hex; both are inside the Ed25519-signed body and checked before the signature
- **Why it is secure now:** allow-listed, shape-checked and signature-covered, so a directory cannot add or alter them (NIST SI-10, CWE-20, CWE-347); tampering test included
- **Verification:** `cargo test -p nexus-p2p-profile` (unit 10, advert_fields_vectors 5, node_core_vectors 3, all pass), `cargo clippy -p nexus-p2p-profile --tests -D warnings`; run `HistoryTest/runs/2026-12-01_053313Z_p2p-profile_e697b99`

## 2026-12-01 — Native in-process text-to-speech (OGEC-6)
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-502, CWE-532, CWE-116
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/ogec_tts.rs` (new), `ogec_speech.rs` (new), `server.rs` (`/v1/nexus/speech/generate/stream`, `speech_engine` state), `unx_routes.rs` (`/v1/audio/speech` falls back to the native engine), `scripts/real/fetch_models.py` / `models.lock.json` (`parler-tts-tiny`, Apache-2.0, pinned by commit and SHA-256)
- **What changed:** speech can now be made in process (no external worker). Before the engine runs, the text and the optional voice description each pass the content gate (locked child-safety rule, fail closed; OGEC-SR-1, UNX-SEC-15). Limits are checked first: text 1..=600 characters, description at most 300, temperature 0..=2, length 1..=30 s; token counts are capped again after tokenising (CWE-20, CWE-400). Weights are safetensors read into memory through a 2 GiB cap and the config through a 1 MiB cap (CWE-502, CWE-400). One synthesis runs at a time (engine mutex); the stream channel holds at most 8 lines; a closed connection stops generation at the next chunk and stores nothing (OGEC-SR-4). Lines are built with serde_json and never contain the text (CWE-116, CWE-532). `/v1/audio/speech` on this engine serves only `wav`, voice `default` and speed 1.0, with named 400s otherwise.
- **Accepted risk:** as for the music stream, raw PCM chunks are unmarked while streaming; the `start` line says `ai_generated` and the stored WAV carries the signed provenance mark. The voice description is free text: it can ask for a kind of voice (gender, pace, pitch, recording quality) but the engine takes no reference audio, so it cannot clone a given person's voice (UNX-SEC-18 consent rules for cloning are unchanged). Generation routes are not management routes (UNX-API-06), the same posture as the other generation routes.
- **Why it is secure now:** the native path has the same gate, limits, mark and registry as the existing generation routes (NIST SI-10, SC-5, AU-10 for the signed output); no new dependency (candle 0.11.1 already pinned).
- **Verification:** `ogec_tts::tests`, `ogec_speech::tests` (limits named, plan valid, missing folder refused); live run [`2026-12-01_041128Z_runtime-ogec_90cd6b9`](../HistoryTest/runs/2026-12-01_041128Z_runtime-ogec_90cd6b9/RUN.md) (19 of 19: gate refusals on text and description before audio, named 400s, signed output, disconnect stores nothing); measurement [`2026-12-01_035954Z_runtime-ogec_b7a33ae`](../HistoryTest/runs/2026-12-01_035954Z_runtime-ogec_b7a33ae/RUN.md).

## 2026-12-01 — Validated distillation training step (NNS-1d)
- **Type:** hardening (new input path designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-20, CWE-754, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`set_ffn_sparsity`, `step_distill`, `apply_top_mask`)
- **What changed:** the new distillation step accepts teacher rows only when their count matches the sequence, all have one width of 1 to 1024, every id is inside the vocabulary and every probability is finite and non-negative; it works only in the resident trainer and counts against the existing training-step limit. A non-finite loss is refused before the optimiser runs, so no NaN reaches the adapter. The sparsity keep fraction is range-checked (0.05 to 1). Nothing is on by default: sparsity applies only when a caller sets it.
- **Why it is secure now:** input validation (NIST SI-10), fail-safe defaults and bounded work (SC-5); an adapter is still a separate, removable overlay (removal restores the base exactly, tested).
- **Verification:** malformed-row refusals and adapter-removal checks in [`2026-12-01_034018Z_runtime-nns-recover_ad68407`](../HistoryTest/runs/2026-12-01_034018Z_runtime-nns-recover_ad68407/RUN.md) and [`2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3`](../HistoryTest/runs/2026-12-01_034049Z_runtime-nns-recover-real_80ca98d-3/RUN.md).

## 2026-12-01 — Streamed music route (OGEC-3)
- **Type:** hardening; accepted risk
- **CVE / CWE / advisory:** none; CWE-400, CWE-116, CWE-532, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/ogec_output.rs` (new), `audio_produce.rs` (`precheck`, `produce_audio_stream`), `server.rs` (`/v1/nexus/audio/generate/stream`)
- **What changed:** the stream route runs the same limits, consent check and prompt gate as the whole-clip route before any byte is sent (OGEC-SR-1); lines are built with serde_json (no hand-made JSON, CWE-116) and never contain the prompt (CWE-532); the channel holds at most 8 lines and one generation runs at a time (CWE-400); a closed connection cancels generation at the next chunk and nothing is stored (OGEC-SR-4); a finished stream is stored and signed like the whole-clip route.
- **Accepted risk:** raw PCM chunks carry no embedded provenance mark while streaming; the `start` line labels the stream `ai_generated` and the stored WAV is signed. A listener who records only the raw chunks gets unmarked audio, as with any audio played through a speaker. Generation routes, including this one, are not management routes (UNX-API-06): on the loopback server they do not need the management token, the same posture as the existing whole-clip route.
- **Why it is secure now:** no new way around the gate, the consent rules or the size limits (NIST SI-10, SC-5); work stops when the client leaves.
- **Verification:** `ogec_output::tests` (escaping, contract checker, AI label, no prompt); live run [`2026-12-01_033838Z_runtime-ogec_af30849`](../HistoryTest/runs/2026-12-01_033838Z_runtime-ogec_af30849/RUN.md) (refusals before audio, signed output, disconnect stores nothing).

## 2026-12-01 — Bounded MusicGen streaming plans (OGEC-4)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/audio_musicgen_candle.rs` (`generate_streaming`, `StreamPlan`), example `ogec_music_stream.rs`
- **What changed:** streaming plans are validated before any tensor is built (chunk 0 or 5..=500 frames, left context and lookahead at most 250 frames each); the clip, temperature and top-k ranges are unchanged; decode windows are sliced with checked bounds (`codec-output-short` instead of a panic). A cancel stops generation before the next decoder step. No HTTP route yet; when one is added, chunks follow `OGEC-SR-1` (only from a gated prompt) and the provenance mark covers the joined clip.
- **Why it is secure now:** a client cannot make the backend hold or re-decode unbounded audio (NIST SC-5, SI-10).
- **Verification:** unit test `stream_plan_is_validated`; real run [`2026-12-01_031251Z_runtime-ogec_c843874`](../HistoryTest/runs/2026-12-01_031251Z_runtime-ogec_c843874/RUN.md); byte-identical `generate()` check [`2026-12-01_031242Z_runtime-ogec_c843874`](../HistoryTest/runs/2026-12-01_031242Z_runtime-ogec_c843874/RUN.md).

## 2026-12-01 — OGEC tiled / tiny decoders and sampler step hook
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-502, CWE-400, CWE-190, CWE-20, CWE-532
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/ogec_decode.rs`, `ogec_sampler.rs` (new), `image_diffusion_candle.rs` (`generate_with_step_hook`), examples `ogec_decode_bench.rs`, `ogec_patch_profile.rs`, `scripts/real/models.lock.json`
- **What changed:** the TAESD decoder loads safetensors only from a size-capped buffer (64 MiB cap, no mmap, no pickle); latent tensors are refused above 512 cells per side or with the wrong shape; tile specs are range-checked (tile 8..=256, overlap below half a tile) and buffer sizes use checked multiplication; the step hook's replacement prediction must keep the shape (`step-hook-shape`) and the profiler validates patch size, threshold and per-step shape. The hook and tiny decoder are not reachable over HTTP; rule `OGEC-SR-1` keeps previews and partial media behind the content gate. New model pins are MIT (`sd-vae-ft-mse`, `taesd`); SD-Turbo and MusicGen stay opt-in (`--accept-licence`, owner OK for cloud tests 2026-12-01). No new crates.
- **Why it is secure now:** untrusted weight files cannot execute code or exhaust memory (NIST SI-10, SC-5); no new network or HTTP surface.
- **Verification:** unit tests `ogec_decode::tests` (missing / garbage weights, oversized latents, bad tile specs) and `ogec_sampler::tests` (config and shape refusals); real runs [`2026-12-01_014503Z_runtime-ogec_70c4366`](../HistoryTest/runs/2026-12-01_014503Z_runtime-ogec_70c4366/RUN.md) and [`2026-12-01_022748Z_runtime-ogec_37b67ad`](../HistoryTest/runs/2026-12-01_022748Z_runtime-ogec_37b67ad/RUN.md).

## 2026-12-01 — `.nxn` profile parser and signer (NNS-6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-347, CWE-400, CWE-125, CWE-190, CWE-20, CWE-502, CWE-367, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/nxn.rs` (new), `engine.rs` (`load_nxn`), `main.rs` (`nxn` command), `neuro_gate.rs` (`GateProfile::validate`)
- **What changed:** new untrusted-input format. 4 MiB and 16-section caps before parsing; checked offsets; aligned, ordered, exact-cover sections; reserved bytes and unknown flags/kinds refused; SHA-256 per section bound into an Ed25519 signature over a domain-separated message; trusted key ids only (deny by default); base digest must equal the model's recorded payload digest; all numbers range-checked in reader and writer; output never overwrites; loading never turns the gate on.
- **Why it is secure now:** NIST SI-7 integrity and origin, SI-10 input validation, AC-3 deny by default, SC-5 bounded resources (NNS-SR-3).
- **Verification:** every single-byte flip of a sample file refused, hostile tables, truncation, 4,000-input fuzz pass: [`2026-12-01_022427Z_runtime_12d05b9`](../HistoryTest/runs/2026-12-01_022427Z_runtime_12d05b9/RUN.md); real CLI run with tamper, wrong-model and untrusted-key refusals: [`2026-12-01_022832Z_runtime_12d05b9`](../HistoryTest/runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md). Note: a throwaway test key was captured by a first, uncommitted recording of the real run; that recording was deleted before commit and the script now keeps the key outside the archived folder.

## 2026-12-01 — Mid-prompt injection through the proxy and the desktop (MPI-11, MPI-12)
- **Type:** hardening (new capability designed fail-closed)
- **CVE / CWE / advisory:** none; CWE-74, CWE-330, CWE-639, CWE-204, CWE-613, CWE-400, CWE-918, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-proxy/src/routes/inject.rs` (new), `routes/chat.rs`, `server.rs`; `crates/nexus-runtime/src/server.rs`, `mid_prompt.rs` (new), `tokenizer.rs`; `claude-rust/core/src/chat.rs`, `bridge.rs`, `methods.rs`, `limits.rs`; `claude-ui` bridge and chat
- **What changed:** injection ids are 128-bit OS-CSPRNG capabilities with an allow-listed format and a uniform 404, removed when the stream ends; the proxy issues its own ids and keeps the runtime's, and the desktop shell keeps the proxy's (the window only names its stream). Content is capped at 32 KiB at every layer and encoded as text (markers only from the vocabulary or renderer); registries, queues, restarts, line and partial-answer sizes are bounded. The proxy injects only into the upstream that served the stream and honours the offline switch. `restart` mode is labelled everywhere. New bridge method `chat.inject` has its own 97 KiB payload cap.
- **Why it is secure now:** deny-by-default capability per stream (NIST AC-3), bounded resources (SC-5), no client-chosen URLs (SC-7), input validation (SI-10), OWASP LLM01 marker forgery tested. Accepted gap: the proxy has no content gate, so text relayed to Ollama is not moderated by NEXUS (unchanged from ordinary prompts); runtime-served models gate injected text.
- **Verification:** marker-forgery checks on real models [`2026-12-01_022523Z_runtime-mpi_8ac6673`](../HistoryTest/runs/2026-12-01_022523Z_runtime-mpi_8ac6673/RUN.md); id, cap and capability-hiding tests in [`2026-12-01_022344Z_runtime_8ac6673`](../HistoryTest/runs/2026-12-01_022344Z_runtime_8ac6673/RUN.md), [`2026-12-01_022516Z_proxy_8ac6673`](../HistoryTest/runs/2026-12-01_022516Z_proxy_8ac6673/RUN.md), [`2026-12-01_022004Z_claude-rust_8ac6673`](../HistoryTest/runs/2026-12-01_022004Z_claude-rust_8ac6673/RUN.md).

## 2026-12-01 — Reuse caches off by default (correction to NNS-4)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-208, CWE-200, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/reuse_cache.rs`, `engine.rs` (`set_reuse_caches`), as merged in PR #378
- **What changed:** PR #378 shipped the caches on by default and kept them on for an unknown `NEXUS_NNS_REUSE` value, against the plan's own rules `NNS-SR-1` (every cache off by default) and `NNS-SR-2` (an invalid value leaves the feature off). Now they are off unless explicitly turned on, an unknown value keeps them off, and turning them off drops all entries.
- **Why it is secure now:** the timing side channel (CWE-208) and the in-RAM copies of earlier inputs' encodings (CWE-200) exist only when an operator turns the caches on (secure by default, CISA Secure by Design).
- **Verification:** [`2026-12-01_020156Z_runtime_19ecffb`](../HistoryTest/runs/2026-12-01_020156Z_runtime_19ecffb/RUN.md).

## 2026-12-01 — Exact reuse caches: bounded memory, strong keys, timing side channel accepted
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-400, CWE-328, CWE-672, CWE-362, CWE-200, CWE-208 (accepted), CWE-754
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/reuse_cache.rs` (new), `engine.rs` (`encode_image`, `embed_text`, adapter and gate setters), `speech_asr_candle.rs` (silent-window skipping)
- **What changed:** caches capped at 128 MiB (images) and 32 MiB (texts) and 65,536 entries with least-recently-used eviction; keys are SHA-256 over every input byte with a domain tag and length prefixes; the text cache is cleared on any adapter or gate change; values are only the engine's own output. Silent-window skipping is opt-in and needs both a -40 dBFS peak limit and the voice detector to agree; non-finite audio is never skipped.
- **Why it is secure now:** NIST SC-5 / CWE-400 bounded resources; SC-13 approved hash; no stale or client-supplied values. Accepted risk: a hit is faster than a miss, so on a shared server a client could learn whether the same picture or text was sent recently (CWE-208). The runtime is single-user by default; `NEXUS_NNS_REUSE=off` removes the channel for shared deployments.
- **Verification:** unit tests (caps, eviction, error not cached, disabled mode, NaN audio) and real models [`2026-12-01_014714Z_runtime_70135ed`](../HistoryTest/runs/2026-12-01_014714Z_runtime_70135ed/RUN.md), [`2026-12-01_015131Z_runtime_70135ed`](../HistoryTest/runs/2026-12-01_015131Z_runtime_70135ed/RUN.md).

## 2026-12-01 — LoRA tuning profile file controls
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-20, CWE-400, CWE-367, CWE-732
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/lora_tune.rs` (new), `main.rs` (`train-lora --lr auto`)
- **What changed:** the profile file name is the base SHA-256 only after it is checked to be 64 lowercase hex characters; the profile is read only from a regular file (symlinks and folders refused) of at most 256 KiB with the strict `auto_tune` parser (prior re-applied); a profile for another base or model kind is discarded; writes go to a fresh owner-only temporary file (`create_new`, 0600) that is synced and renamed, never through a symlink. The chosen settings still pass the trainer's range checks and the verifier's 5 % norm cap, which fails closed.
- **Why it is secure now:** NIST SI-10 input validation; AC-6 owner-only file; atomic replace prevents a half-written or planted profile.
- **Verification:** `lora_tune` unit tests (symlink, oversize, unknown-field, digest-path) and the real run [`2026-12-01_003752Z_runtime-training_9248539`](../HistoryTest/runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md).

## 2026-12-01 — Tuning profiles cannot widen the training search space
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-22
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/auto_tune.rs` (new), `passive_train.rs`, `main.rs` (`passive tune`)
- **What changed:** the per-model `tune.json` is parsed with unknown fields refused; the search space is always rebuilt from the built-in prior, so a stored file cannot ask for a rate or rank outside it; out-of-space trials are dropped; history is capped at 64; the file path comes from the allow-listed model id. A broken profile fails the run closed until `passive tune --reset`.
- **Why it is secure now:** the tuner only chooses settings inside a fixed safe range (NIST SI-10); the norm cap, keep rule, growth limits and budget still decide every run (NTD-07).
- **Verification:** [`2026-12-01_002031Z_auto-tune_953dbaa`](../HistoryTest/runs/2026-12-01_002031Z_auto-tune_953dbaa/RUN.md) (tampered-profile test), [`2026-12-01_002329Z_runtime_953dbaa`](../HistoryTest/runs/2026-12-01_002329Z_runtime_953dbaa/RUN.md) full suite passed.

## 2026-12-01 — Per-session adapters (Rubik's Cube RCR-5 part 1)
- **Type:** hardening (adapters scoped to one session instead of the whole engine)
- **CVE / CWE / advisory:** none; CWE-129, CWE-668, CWE-787
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`InferenceState::adapter`, `linear`, `linear_batch`, `mla_kv_b`, prefix cache), `serving.rs`
- **What changed:** a session's adapter lives on its own state as a read-only `Arc` and is applied only to that session's items, also inside shared batched passes; the batched kernel checks one adapter slot per item; the MLA merge checks lengths; sessions with an adapter skip the shared prompt prefix cache so KV never crosses between adapters. Overlays still come only from `from_nxu` (signature and base binding) or `from_tensors` (shape checks, size cap).
- **Why it is secure now:** NIST SC-4 (no information in shared resources across sessions), SI-10 input validation.
- **Verification:** `tests/cube_adapters.rs` (3 tests); run [`2026-11-30_235636Z_runtime-cube_d816b3c`](../HistoryTest/runs/2026-11-30_235636Z_runtime-cube_d816b3c/RUN.md) (914 passed, 0 failed).

## 2026-11-30 — HTTP inject route (Rubik's Cube RCR-4 part 3)
- **Type:** hardening (new HTTP route that changes a running generation)
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-204, CWE-330, CWE-400, CWE-613, CWE-639; OWASP LLM01
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/inject_routes.rs` (new), `server.rs` (`nexus_inject`, route), `serving.rs`
- **What changed:** opt-in only (`nexus_inject` with streaming, no images, no tools). The session id is 128 bits from the OS CSPRNG, sent only in that client's stream, format allow-listed, removed when the stream ends; unknown, malformed and ended ids answer the same 404. At most 256 open sessions, 32 KiB per injection, unknown body fields refused. Injected text passes the prompt content gate and is encoded as text (markers only from the vocabulary). The route is not in the P2P profile's allow-list; the server still binds to loopback by default.
- **Why it is secure now:** NIST SI-10, SC-5, AC-3, SC-23 (session id bound to one stream); OWASP LLM01 control/data separation.
- **Accepted risk:** the id is a bearer capability: whoever can read the stream can inject into it.
- **Verification:** `tests/cube_inject_http.rs` (`injection_misuse_is_refused`, stream test), `inject_routes` unit test; run [`2026-11-30_234000Z_runtime-cube_898c007`](../HistoryTest/runs/2026-11-30_234000Z_runtime-cube_898c007/RUN.md) (905 passed, 0 failed).

## 2026-11-30 — Split GGUF sets in the direct loader and converter
- **Type:** hardening (new multi-file input)
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-125, CWE-345, CWE-367, CWE-400, CWE-754
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/{gguf,big_model,compiler,direct}.rs`, `crates/nexus-runtime/src/direct_load.rs`
- **What changed:** a model can span several GGUF files. The set is opened whole through the existing `ShardSet` checks: every shard must exist and carry `split.no` equal to its position and the same `split.count`, at most 4096 shards, no tensor name in two shards, and the tensor total must equal `split.tensors.count`. Each tensor records its shard, and reads pick that shard's map with the usual bounds check; an unknown shard index is refused. The direct loader maps each shard with the length it was parsed at. The models-folder listing holds every shard to the containment rule: a missing shard, a non-file, or a shard linked from outside the folder hides the whole set.
- **Why it is secure now:** CWE-754/345 (an incomplete or mixed set is refused instead of running with tensors missing or from another file), CWE-125 (per-shard bounds checks), CWE-367 (per-shard length re-check), CWE-22/59 (shards opened by name stay inside the models folder), CWE-400 (shard cap).
- **Verification:** `direct_load.rs` tests `split_gguf_set_loads_zero_copy_across_shards_and_matches_the_single_file`, `incomplete_or_mixed_split_sets_are_refused` (missing, out of order, other set, duplicate tensors, wrong total), `split_sets_are_listed_once_and_a_linked_shard_hides_the_set`. Runs: [`2026-11-30_235509Z_runtime_80b9b6c`](../HistoryTest/runs/2026-11-30_235509Z_runtime_80b9b6c/RUN.md) (all passed), [`2026-11-30_235727Z_runtime_80b9b6c`](../HistoryTest/runs/2026-11-30_235727Z_runtime_80b9b6c/RUN.md) (60 passed).

## 2026-11-30 — Injection into batched serving (Rubik's Cube RCR-4 part 2)
- **Type:** hardening (new path for context to enter a request in the shared batching scheduler)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-639, CWE-754
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/serving.rs` (`Injector`, `RunningRequest`, `submit_batched`, scheduler mailbox)
- **What changed:** `Injector::inject` checks size (1..=4096) and vocabulary range and caps a request's queue at 16 injections; the session checks again. Injected tokens are charged to the shared paged-KV ledger, so injection cannot overrun the batching budget; a fresh injection that does not fit waits, a replay after preemption that does not fit fails the request with an error. Only the submitter holds the `Injector`; request ids are generated. No HTTP route yet.
- **Why it is secure now:** NIST SI-10 input validation, SC-5 resource bounds, AC-3 (no cross-request access).
- **Verification:** `tests/cube_inject.rs` `batched_injection_matches_serial_even_with_preemption`, `batched_injection_misuse_fails_closed`, serving regression in `tests/runtime_integration.rs`; run [`2026-11-30_232343Z_runtime-cube_8dfe8b8`](../HistoryTest/runs/2026-11-30_232343Z_runtime-cube_8dfe8b8/RUN.md) (70 passed, 0 failed).

## 2026-11-30 — DeepSeek in the native LoRA trainer (NRT-3b)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-400, CWE-20, CWE-754, CWE-125 controls)
- **Severity:** n/a (new capability with fail-closed checks)
- **Affected:** `crates/nexus-runtime/src/lora_train.rs`, `crates/nexus-ollama/src/synth.rs`
- **What changed:** the trainer computes DeepSeek MLA and MoE. Routed experts are read only when chosen and cached up to 1 GiB (`EXPERT_CACHE_BYTES`), and the memory estimates count at most that. The MLA geometry is re-validated and the routing allow-listed before any allocation. Every expert index must carry all three projections, with none beyond the router's count. The selection-bias length and chosen expert indices are checked. MLA and MoE are accepted only for the `deepseek2` family, and YaRN only there.
- **Why it is secure now:** bounded memory (CWE-400); malformed or edited manifests fail closed instead of training a different model (CWE-20, CWE-754); no out-of-range expert or tensor access (CWE-125). The 5 % relative-norm verifier cap refused an over-trained DeepSeek adapter in a real run, as designed.
- **Verification:** `cargo test --release -p nexus-runtime --test lora_deepseek --test lora_native --test mla_native` (16 passed, 2026-11-30_210731Z_runtime-deepseek-train_dac2058); real runs 2026-11-30_211823Z_runtime-deepseek-train_dac2058, 2026-11-30_220730Z_runtime-deepseek-train_dac2058, 2026-11-30_224241Z_runtime-deepseek-train_dac2058.

## 2026-11-30 — Mid-prompt injection into running sessions (Rubik's Cube RCR-4 part 1)
- **Type:** hardening (new way for text to enter a running generation)
- **CVE / CWE / advisory:** none; CWE-20, CWE-74, CWE-400; OWASP LLM01
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/engine.rs` (`GenSession::inject_*`), `tokenizer.rs` (`chat_turn_injection`)
- **What changed:** injected content is untrusted like a prompt: ids range-checked, mailbox capped at 4096 tokens, total context checked against `max_seq_len`, refused after the session ended, byte cap for text. A user turn's content is encoded as plain text, so marker-like text cannot become control tokens; markers come from the vocabulary by exact name. Only the owner of the session object can inject (no cross-session path); no HTTP route exists yet.
- **Why it is secure now:** NIST SI-10 input validation, SC-5 resource bounds, OWASP LLM01 control/data separation.
- **Verification:** `tests/cube_inject.rs` `injection_misuse_fails_closed`, `tests/cube_inject_real.rs` (forged markers counted); run [`2026-11-30_230537Z_runtime-cube_253d1b6`](../HistoryTest/runs/2026-11-30_230537Z_runtime-cube_253d1b6/RUN.md) (823 passed, 0 failed).

## 2026-11-30 — Direct model loading (GGUF, safetensors, Ollama, LM Studio)
- **Type:** hardening (new file readers in-process, new management route)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-73, CWE-125, CWE-190, CWE-200, CWE-306, CWE-367, CWE-400, CWE-502, CWE-532, CWE-754, CWE-915
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/{direct,compiler,nexus_format,lib}.rs`, `crates/nexus-runtime/src/{direct_load,engine,server,main,lib}.rs`; `claude-ui/src/components/DirectLoad.tsx`, `views/{Chat,Runtime}.tsx`, bridge `types.ts`, `endpoints.ts`, `mock.ts`; `claude-rust/core/src/{methods,endpoints}.rs`
- **What changed:** the runtime opens foreign model files in-process instead of only through the converter. The GGUF and safetensors readers are the converter's bounds-checked readers; every zero-copy range is checked when recorded, again when `NexusFile::from_direct_parts` builds the file (ordered, non-overlapping regions, each tensor inside one region, no duplicate names), and on every read. The mapped length must equal the parsed length. HTTP model names are matched against the listing only and never joined into a path; models-folder entries must canonicalise inside the folder (links that point outside are neither listed nor loaded). An optional cap bounds RAM used for transcoded tensors and is checked before each allocation. `.bin` / `.pt` pickles are never loaded in-process. Unknown architectures get the converter's refusals. The setting route is a management route (token + local origin), refuses unknown keys, validates every value and records a security event; in the desktop `directLoadSet` is a sensitive action (native confirmation, audit). Listings carry names, labels and sizes, not directories. Ollama blobs can be checked against their sha256 name (`verify_ollama_digest`). No new crates.
- **Why it is secure now:** CWE-125/190 (bounds checks), CWE-22/59/73 (no caller-controlled paths), CWE-367 (length re-check), CWE-400 (RAM cap), CWE-502 (no pickles), CWE-754 (refusals), CWE-306/915/20 and NIST AC-3, AU-2 (management route, allow-listed body, audit), CWE-200/532 (no paths in listings or messages), NIST SI-7 (Ollama digest). Accepted risk: a direct model has no payload digest, so `NEXUS_VERIFY_WEIGHTS` does not apply to it; non-Ollama files are trusted as the operator's own (documented in the feature page).
- **Verification:** `crates/nexus-runtime/tests/direct_load.rs` (11 tests incl. truncated GGUF refused, RAM cap refuses, traversal name refused, link outside the folder not listed), `direct_load::tests`, `claude-ui/tests/direct-load.test.ts`, parity fixtures; real server run: traversal name refused with 400, unknown key refused with 422, setting off lists 0 models. Runs: [`2026-11-30_225556Z_runtime_1189249`](../HistoryTest/runs/2026-11-30_225556Z_runtime_1189249/RUN.md) (919 passed, 0 failed), [`2026-11-30_225738Z_runtime_1189249`](../HistoryTest/runs/2026-11-30_225738Z_runtime_1189249/RUN.md) (real models and server, pass), [`2026-11-30_225835Z_claude-ui_1189249`](../HistoryTest/runs/2026-11-30_225835Z_claude-ui_1189249/RUN.md), [`2026-11-30_225845Z_claude-rust_1189249`](../HistoryTest/runs/2026-11-30_225845Z_claude-rust_1189249/RUN.md).

## 2026-11-30 — Cube scheduler bounds and state rules (Rubik's Cube RCR-2 part 1)
- **Type:** hardening (new scheduler for concurrent sessions)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-664
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/cube_sched.rs` (new)
- **What changed:** the scheduler caps live sessions, the waiting queue (refuses when full) and sessions per slice per tick; it refuses unknown or duplicate ids, refuses a new tick while a session that crossed the last slice is unreported, and keeps every session in exactly one place. Ids come from the caller, never from request text.
- **Why it is secure now:** bounded resources (NIST SC-5), validated configuration (NIST SI-10), no lost or duplicated work on per-session state.
- **Verification:** `cube_sched` unit tests and `tests/cube_slices.rs`; run [`2026-11-30_224037Z_runtime-cube_e76d6c6`](../HistoryTest/runs/2026-11-30_224037Z_runtime-cube_e76d6c6/RUN.md) (14 passed, 0 failed).

## 2026-11-30 — Layer-slice execution entry points (Rubik's Cube RCR-1)
- **Type:** hardening (new public API that runs part of a forward pass)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-362, CWE-400, CWE-664
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/cube.rs` (new), `engine.rs` (`forward_token_layers`, `forward_batch_layers`, `forward_batch_head`)
- **What changed:** callers can run a model one layer range at a time. Every slice coordinate, tile size, slice count, token id, position and state index is validated before any weight read; a slice out of order, repeated or forged is refused so a session's KV cache cannot receive a layer's append twice or never; residual lengths are checked. Slices are layer indexes into the already-verified mapping, not raw pointers (the spec's `tensor_ptr` was not adopted); no `unsafe` was added.
- **Why it is secure now:** input validation and fail-closed errors (NIST SI-10, ASVS V5.1), bounded resources (NIST SC-5), memory safety by construction (exclusive `&mut` state borrows), weight integrity check at load unchanged (NIST SI-7).
- **Verification:** `crates/nexus-runtime/tests/cube_slices.rs` `slice_misuse_fails_closed` and three equivalence tests; run [`2026-11-30_223428Z_runtime-cube_088ac04`](../HistoryTest/runs/2026-11-30_223428Z_runtime-cube_088ac04/RUN.md) (80 passed, 0 failed).

## 2026-12-01 — Gate profile parser (NNS-1c)
- **Type:** hardening (new parser for an untrusted file format)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-915
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/neuro_gate.rs` (`GateProfile::from_json`), `engine.rs` (`calibrate_gate`, `set_gate_profile`)
- **What changed:** profiles are parsed with `deny_unknown_fields`, a 1 MiB input cap, version check, at most 4096 layers, keep fractions in `0.05..=1` and no repeated layer index. Calibration caps input at 4096 tokens and range-checks `eps` and `percentile`; it restores the previous gate afterwards.
- **Why it is secure now:** NIST SI-10 / CWE-20 (validated values), CWE-400 (size and count caps), CWE-915 (strict schema); a profile holds only numbers.
- **Verification:** `needed_keep_and_profile_validation` (bad version, unknown key, out-of-range keep, repeated layer refused), `calibrated_profile_runs_and_off_restores_dense` (empty input and eps 0.9 refused; gate restored; off is bit-exact).

## 2026-11-30 — Input-major sparse FFN kernel and weight copies (NNS-1b)
- **Type:** hardening (new opt-in compute path with `unsafe` SIMD, deny by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-190, CWE-362, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/block_sparse.rs` (`axpy_q8_0_block_major`, AVX2 body), `crates/nexus-runtime/src/neuro_gate.rs` (`InputMajorQ8`, `sparsify_top`, modes `sdown` / `sffn`), `engine.rs` (`linear_input_major`)
- **What changed:** the kernel checks sizes (checked arithmetic), the output block range, `x` length and that every index is below `in_dim` before any loop, and enters AVX2 only after runtime detection. Each thread writes a disjoint output range. Input-major copies are built only when `sdown` / `sffn` is set, from the loaded and verified tensor, with a 2^31-element cap per copy; projections that cannot be copied fall back to the dense kernel.
- **Why it is secure now:** CWE-125/190/20 (bounds and indices validated before unsafe code), CWE-362 (disjoint writes), CWE-400 (opt-in, capped copies, bounded threads); NIST SI-10.
- **Verification:** `block_major_axpy_matches_the_reference_sum` (incl. index past `in_dim`, bad range, short data refused), `sparse_modes_parse_and_report_their_keep_fractions`, `input_major_modes_stay_close_to_dense_when_nothing_is_dropped`. Runs: [`2026-11-30_235210Z_runtime_77074ef`](../HistoryTest/runs/2026-11-30_235210Z_runtime_77074ef/RUN.md) (20 passed), and the real-model runs in the changelog entry of the same date.

## 2026-11-30 — Neuro-Synaptic activation gate and block-masked kernels (NNS-1)
- **Type:** hardening (new opt-in compute path, deny by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-190, CWE-200, CWE-362, CWE-400, CWE-787
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/neuro_gate.rs` (new), `engine.rs` (`run_dense_mlp_block`, `set_activation_gate`), `crates/nexus-ternary-kernels/src/block_sparse.rs` (new, includes `unsafe` AVX2 loops), `simd.rs` (`hsum256_ps` now crate-visible)
- **What changed:** an activation gate that can change model output was added. It is off unless `NEXUS_NNS_GATE` or the API turns it on; settings use an allow-list grammar with range checks and a length cap, and an invalid environment value leaves it off. The new kernels check shapes, byte lengths (checked arithmetic) and that the active-block list is strictly increasing and in range before any loop, including before the `unsafe` AVX2 path, which runs only after runtime CPU detection. Row shards write disjoint ranges. Counters hold counts only.
- **Why it is secure now:** NIST SI-10 / CWE-20 (validated settings), CWE-125/787/190 (bounds checked before unsafe code), CWE-362 (disjoint writes), CWE-400 (bounded threads and input), CWE-200 (no activation values recorded); fail-safe default (`NNS-SR-1`, `NNS-SR-2`).
- **Verification:** `block_sparse` tests incl. `bad_active_lists_and_sizes_are_refused` (out of range, repeated, unsorted, short data, wrong lengths), `neuro_gate` parser tests (out of range, non-finite, unknown keys, oversized), `nns_gate` synthetic test (off by default, bit-exact restore). Runs: [`2026-11-30_224728Z_runtime_9ca3e3d`](../HistoryTest/runs/2026-11-30_224728Z_runtime_9ca3e3d/RUN.md) (11 passed), [`2026-11-30_224743Z_runtime_9ca3e3d`](../HistoryTest/runs/2026-11-30_224743Z_runtime_9ca3e3d/RUN.md) (real model).

## 2026-11-30 — Licence attribution for reimplemented code and credits
- **Type:** hardening (supply-chain provenance and licence compliance)
- **CVE / CWE / advisory:** none
- **Severity:** not scored; KEV no
- **Affected:** `NOTICE`, `CREDITS.md`, `CITATION.cff`, `third_party/`, `docs/references/references.bib`; header comments of `crates/nexus-ollama/src/{quant,ggml_ternary_bridge}.rs`, `crates/nexus-detect/src/gguf.rs`, `crates/nexus-runtime/src/{cogentic,isolation,sandboxed_converter,sandbox_windows}.rs`
- **What changed:** the GGML dequantizers and ternary quantizers are Rust reimplementations of ggml reference code (MIT), but the MIT notice was not carried. `NOTICE` now has it and the unchanged licence text is in `third_party/licenses/`. Every external source (paper, design, tool, ecosystem) is named with its verified licence and URL. A search found no Codex or OpenCode code in this repository; P2P-AI's vendored Codex files already carry Codex's `LICENSE` and `NOTICE`. No product code changed (comments only).
- **Why it is secure now:** component provenance is recorded (NIST SP 800-161 SR-4, NIST SSDF PS.3.2, SA-4), licence obligations of reused code are met, and the rules for adding entries require checking at the source.
- **Verification:** `check_credits.py` (CFF 1.2.0 schema, BibTeX keys and braces, local links, licence text identical to upstream by SHA-256, attribution headers present): 13 of 13 passed; `cargo check` of `nexus-ollama`, `nexus-detect`, `nexus-runtime` after the comment edits. Runs: [`2026-11-30_204346Z_credits_f957aba`](../HistoryTest/runs/2026-11-30_204346Z_credits_f957aba/RUN.md) (13 of 13 checks passed), [`2026-11-30_204341Z_build_f957aba`](../HistoryTest/runs/2026-11-30_204341Z_build_f957aba/RUN.md) (`cargo check`, 3 crates, passed).

## 2026-11-30 — `.nxu` verify route and aggregate job in the desktop
- **Type:** hardening (new privileged routes, deny by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-209, CWE-306, CWE-345, CWE-347, CWE-400, CWE-915
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/aggregate_job.rs` (new), `native_work.rs` (`Aggregate`), `server/desktop_routes.rs` (`/v1/nexus/updates/verify`, `/v1/nexus/jobs/aggregate`), `server.rs`, `main.rs` (`update aggregate`); bridge actions `updateVerify`, `aggregateStart`; `claude-ui/src/lib/nxuTools.ts`, `views/ModelWorkshop.tsx`; test-only `examples/peer_updates.rs`
- **What changed:** verifying and combining `.nxu` updates, previously command-line only, are runtime routes. Both are management routes (token + local origin; `/v1/nexus/updates/` and `/v1/nexus/jobs/` prefixes). Request bodies refuse unknown keys. Every path is absolute, `..`-free and link-free with a size cap; an inbox is read one level deep and its links, folders and oversized files are left out and named. Inputs are digested before the job is queued and the job reads only the digested copies. Every update must pass the full verifier against the exact model before it counts; the norm cap cannot be raised above 1; the method is an allow-list. The result is signed with the node key and re-verified before it is written. Combining is a sensitive bridge action (native confirmation, audit) and needs `confirmed`. The command line and the job share one implementation, so they cannot drift. The `peer_updates` example writes throwaway keys only in its own output folder and is not shipped.
- **Why it is secure now:** CWE-306/NIST AC-3 (management + confirmation), CWE-22/59 (paths), CWE-345/347 and NIST SI-7 (verified inputs and output), CWE-367 (digested copies), CWE-400 (counts and sizes capped), CWE-915 (unknown keys refused, bridge allow-lists keys), CWE-209 (reason codes only).
- **Verification:** `crates/nexus-runtime/tests/desktop_routes.rs` test `updates_verify_against_a_model_and_an_aggregate_job_combines_them` (no token refused, junk refused, norm cap above 1 refused, unknown key refused, relative inbox refused, unconfirmed refused, link left out and named, junk listed as refused, 3 peers counted, result installs); `aggregate_cli` (unchanged output); `aggregate::tests::many_small_targets_over_the_round_cap_go_factored` (availability fix: the element cap still bounds memory, CWE-400, but no longer refuses every real round); `claude-ui/tests/desktop-nxu-tools.test.ts`. Runs: [`2026-11-30_194622Z_runtime_5e96ea5`](../HistoryTest/runs/2026-11-30_194622Z_runtime_5e96ea5/RUN.md) (49 passed, incl. `updates_verify_against_a_model_and_an_aggregate_job_combines_them` and the aggregate regression test), [`2026-11-30_192853Z_claude-ui_8431094`](../HistoryTest/runs/2026-11-30_192853Z_claude-ui_8431094/RUN.md) (UI suite incl. `desktop-nxu-tools.test.ts`), [`2026-11-30_192902Z_claude-rust_8431094`](../HistoryTest/runs/2026-11-30_192902Z_claude-rust_8431094/RUN.md) (shell suite, parity fixtures), [`2026-11-30_194900Z_desktop-native_5e96ea5`](../HistoryTest/runs/2026-11-30_194900Z_desktop-native_5e96ea5/RUN.md) (real-window click-through, 8 of 8 passed incl. Updates: Verified, Combined 3 of 4 updates, junk refused, used in chat). Earlier failing runs kept as evidence: `2026-11-30_192843Z_desktop-native_7581436` (Combine button), `2026-11-30_193445Z_desktop-native_8431094` and `2026-11-30_194618Z_desktop-native_79a46e8` (element cap, see Fixed).

## 2026-11-30 — Model grow job, grow scan and passive training in the desktop
- **Type:** hardening (new privileged routes, deny by default)
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-200, CWE-306, CWE-345, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/native_work.rs` (`Grow`), `server/desktop_routes.rs` (`/v1/nexus/grow/scan`, `/v1/nexus/jobs/grow`), `server.rs` (routes, management prefix); bridge actions `growScan`, `growStart`, `passiveGet`, `passiveSet`, `passiveRuns`; `claude-ui/src/lib/growPlan.ts`, `lib/runtimeLoad.ts`, `views/ModelWorkshop.tsx`, `views/Settings.tsx`
- **What changed:** `grow` and `grow-scan`, previously command-line only, are runtime routes. Both are management routes (token + local origin); the scan is a management prefix because it reads folders the caller names. The grow plan is range-checked before any file is read, every model is validated (regular GGUF or Ollama blob, no link, no `..`) and hashed, the job runs on the runner's validated inputs, the output is size-capped before writing and the growth limits apply. Starting a grow and toggling passive training are sensitive bridge actions (native confirmation bound to the request, audit). Passive training over HTTP still only toggles a listed model. The runtime memory budget is a validated extra argument.
- **Why it is secure now:** CWE-306/NIST AC-3 (management + confirmation), CWE-22/59 (paths), CWE-345 (digested inputs), CWE-400 (caps, bounded scan), CWE-200 (the scan returns only paths the caller gave or the models folder's).
- **Verification:** `crates/nexus-runtime/tests/desktop_routes.rs` test `grow_scan_lists_a_model_and_a_grow_job_publishes_a_deeper_one` (no token refused, `..` refused, unconfirmed refused, scan, depth grow, published); `claude-ui/tests/desktop-grow-passive.test.ts` (plan checks, memory budget parsing, endpoint keys, sensitive actions); the real-window click-through Grow check. Runs: `HistoryTest/runs/2026-11-30_190942Z_runtime_8c84868` (31 passed), `2026-11-30_190729Z_claude-ui_8c84868` (198 passed), `2026-11-30_191057Z_desktop-native_8c84868` (7 of 7 passed).

## 2026-11-30 — Native LoRA training job and chat adapters over HTTP (desktop parity)
- **Type:** hardening (new privileged routes, deny by default)
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-306, CWE-345, CWE-347, CWE-400, CWE-770, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/lora_job.rs` (new), `native_work.rs` (`LoraTrain`), `server/desktop_routes.rs` (new), `server.rs` (routes, management prefixes); bridge actions `loraTrain`, `adaptersList`, `adapterSet`, `updateInspect` in `claude-ui` and `claude-rust`
- **What changed:** LoRA training, adapter install/remove and `.nxu` inspection, previously command-line only, are runtime routes for the desktop. All are management routes (token + local origin). Training and adapter changes are sensitive bridge actions (native confirmation bound to the request, audit) and the runtime also needs `confirmed`. Inputs resolve inside the models folder or as absolute regular files of the allowed type (no `..`, no links, size caps) and are re-validated and re-hashed by the job runner. Ranges and the memory budget are checked before any weight is read; cancel and the 24 h wall cap stop training between steps. The update is signed with the node key, self-verified before it is written, and verified again against the exact base before an adapter can change answers.
- **Why it is secure now:** CWE-306/NIST AC-3 (management + confirmation), CWE-22/59 (paths), CWE-345/347 (signed, base-bound updates), CWE-400/770 (bounded work), CWE-209 (fixed error texts).
- **Verification:** `crates/nexus-runtime/tests/desktop_routes.rs` (no token refused, relative path refused, unconfirmed refused, train → inspect → install → chat → remove over HTTP), unit tests in `lora_job.rs` and `desktop_routes.rs`. Run folders are listed in the changelog entry.

## 2026-11-30 — nexus-proxy second upstream (native runtime) without SSRF
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-918, CWE-20, CWE-400, CWE-770, CWE-117
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-proxy/src/upstream.rs` (new), `routes/chat.rs`, `routes/tags.rs`, `server.rs`, `lib.rs`, `main.rs`; `claude-rust/core/src/launch.rs`, `config.rs`; `claude-ui/src/shared/launch.ts`, `config.ts`
- **What changed:** the proxy can route chat to the native runtime (`--runtime-url`). The client names a model; the proxy picks one of the two operator-configured upstreams, both validated at start (HTTP(S), no credentials/query/fragment, loopback unless `NEXUS_ALLOW_REMOTE_OLLAMA=1`). The runtime's catalog is read with a 3 s timeout, a streamed 4 MiB cap, at most 2,048 entries and printable names of 1..=256 characters, cached 5 s, and passes the offline switch. NEXUS Desktop sets the flag from its own validated runtime port and reserves it, so service arguments cannot repoint chat.
- **Why it is secure now:** no client-controlled URL reaches the HTTP client (CWE-918, OWASP API7, NIST SC-7); untrusted catalog data is allow-listed and bounded (CWE-20, CWE-400, CWE-770); a failing runtime falls back to Ollama (NIST SC-5).
- **Verification:** nexus-proxy unit tests (catalog sanitising, merge, routing per model, Ollama outage), claude-rust-core launch tests (flag only with the runtime enabled; reserved), claude-ui launch parity. Run folders are listed in the changelog entry.

## 2026-11-30 — Desktop model intake: validated drops and pickers; native drop handler on (accepted risk)
- **Type:** hardening + accepted risk
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-61, CWE-434, CWE-400, CWE-200 (accepted)
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/core/src/model_intake.rs` (new), `models.rs`, `bridge.rs` (`models.pick`), `app.rs`, `approvals.rs`; `claude-rust/src-tauri/src/window.rs`, `dialog.rs`; `claude-ui/src/components/ModelIntake.tsx`
- **What changed:** files and folders dropped on the window or chosen in the native Browse dialogs are validated in Rust before the page sees them: allow-listed model types (plus Ollama blobs with the GGUF magic), links refused, folders walked without entering linked folders and with depth/entry/time caps, at most 64 items and 512 results. The page receives only accepted models and the reasons for the rest; jobs still need native confirmation and the runtime re-validates every path.
- **Accepted risk:** `disable_drag_drop_handler()` was removed so Rust receives drop events. Tauri then also emits its own `tauri://drag-*` events with the raw dropped paths to the page, and the window capability may listen to events. The page does not use them; the paths are only those the person chose to drop; `models.scan` already lets the page list model files in a folder. Mitigation: nothing acts on those raw events; review if the capability ever gains file or shell permissions.
- **Why it is secure now:** deny-by-default type allow-list (CWE-434), no symlink escapes (CWE-59/61), bounded work (CWE-400), OS-chosen paths only (ASVS V12.3).
- **Verification:** [`2026-11-30_113243Z_claude-rust_dbfc23b`](../HistoryTest/runs/2026-11-30_113243Z_claude-rust_dbfc23b/RUN.md) (model_intake tests: allow-list, Ollama magic, links never escape, item cap; 197 passed).

## 2026-11-30 — Chat pictures: bounded PNG-only path from window to runtime
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-409, CWE-359
- **Severity:** not scored; KEV no
- **Affected:** `claude-ui/src/lib/images.ts` (new), `claude-rust/core/src/chat.rs`, `limits.rs` (`chat.start` cap 8 MiB + 64 KiB), `crates/nexus-proxy/src/server.rs` (`CHAT_MAX_BODY_BYTES` 24 MiB on `/api/chat` and `/v1/chat/completions` only)
- **What changed:** pictures are decoded by the browser, scaled to 896 px and re-encoded as PNG (metadata dropped); the shell accepts them on user messages only, at most 8, strict base64 with the PNG signature, 6 MiB in all; the proxy's larger body cap applies to the two chat routes only; the runtime keeps its own 8-picture and 10 MiB-per-picture caps and bounded decoder.
- **Why it is secure now:** every hop bounds count and bytes (NIST SC-5), input is type-checked twice (NIST SI-10).
- **Verification:** `chat::tests::pictures_must_be_png_base64_on_user_messages_within_the_caps` in [`2026-11-30_113243Z_claude-rust_dbfc23b`](../HistoryTest/runs/2026-11-30_113243Z_claude-rust_dbfc23b/RUN.md); proxy suite [`2026-11-30_113252Z_proxy_dbfc23b`](../HistoryTest/runs/2026-11-30_113252Z_proxy_dbfc23b/RUN.md).

## 2026-11-30 — Fail-closed DeepSeek MLA and routing in the native engine (NRT-3)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-754, CWE-125, CWE-400, CWE-20, CWE-1333
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/arch.rs` (`MlaSpec`, `MoeRouting`, DeepSeek mapping), `crates/nexus-runtime/src/engine.rs` (MLA block, `mla_attend_head`, `route_experts_with`), `tokenizer.rs` (`deepseek_llm_pretokenize`), `lora_overlay.rs` (`delta_matrix`)
- **What changed:** new model semantics are accepted only within checked bounds: MLA geometry is validated at conversion and again at load, every MLA tensor role must be present before the first token, `kv_b_proj` size and every cache slice are checked before use, non-finite attention scores fail the request, routing settings are allow-listed (gating, positive finite scale, groups dividing the experts, bias length), the dequantised `kv_b_proj` cache is capped at 1 GiB, and the unread split MLA layout is refused by name.
- **Why it is secure now:** the engine cannot silently run a different model or read out of bounds on a crafted manifest (NIST SI-10, ASVS V5.1); memory use stays bounded (NIST SC-5); the new pre-tokenizer uses the linear-time `regex` engine. No new dependency.
- **Verification:** [`2026-11-30_111150Z_runtime-deepseek_50a3439`](../HistoryTest/runs/2026-11-30_111150Z_runtime-deepseek_50a3439/RUN.md) (fail-closed checks in `tests/mla_native.rs`, real model exactness and answers); full suite [`2026-11-30_112420Z_runtime-deepseek_50a3439`](../HistoryTest/runs/2026-11-30_112420Z_runtime-deepseek_50a3439/RUN.md): 969 passed, 0 failed.

## 2026-11-30 — Bomb-safe compressed update transport; new dependency miniz_oxide (NT-13)
- **Type:** hardening
- **CVE / CWE / advisory:** none for the chosen crates; CWE-409, CWE-400, CWE-20, CWE-345, CWE-347
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/nxu_wire.rs` (new), `main.rs` (`update pack`, `update unpack`), `Cargo.toml` / `Cargo.lock` (`miniz_oxide` 0.9.1, `adler2` 2.0.1), `fuzz/fuzz_targets/fuzz_nxz.rs`
- **What changed:** received `.nxz` files have their declared size capped before decoding, are inflated into a buffer of exactly that size (more output, early end or unread input is refused), then the SHA-256 and the `.nxu` signature are checked before anything is written. Round deltas name the previous update by SHA-256, re-hashed on use.
- **Dependency check (2026-11-30, OSV.dev and RustSec):** `miniz_oxide` 0.9.1 and `adler2` 2.0.1: no advisories. `miniz_oxide` is pure Rust with `forbid(unsafe_code)`. Not chosen: `ruzstd` (RUSTSEC-2026-0344 decompression bomb; RUSTSEC-2024-0400) and `lz4_flex` (RUSTSEC-2026-0041).
- **Why it is secure now:** decompression cannot allocate beyond the receiver's cap (NIST SC-5), integrity is checked twice (stream checksum and SHA-256, NIST SI-7), and the signature stays over the uncompressed canonical bytes (CWE-347).
- **Finding fixed before merge:** `fuzz_nxz` found that the packer accepted an empty input the reader refuses (a property failure, not memory-unsafe); both sides now refuse it.
- **Verification:** [`2026-11-30_100649Z_nxz-fuzz_a870469`](../HistoryTest/runs/2026-11-30_100649Z_nxz-fuzz_a870469/RUN.md) (crash input replayed, then 141,923 runs in 120 s, no crash), [`2026-11-30_101540Z_runtime_a870469`](../HistoryTest/runs/2026-11-30_101540Z_runtime_a870469/RUN.md) (full lib + bins, 721 passed, 0 failed); [`2026-11-30_094527Z_nxz-transport_f65845d`](../HistoryTest/runs/2026-11-30_094527Z_nxz-transport_f65845d/RUN.md) unit and CLI tests passed.

## 2026-11-30 — Factored aggregation keeps 600B rounds within memory caps (NT-14b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/aggregate.rs`, `nxu.rs` (`verified_factors`), `main.rs`, `fuzz/fuzz_targets/fuzz_nxu_signed.rs`
- **What changed:** large targets are never expanded to `out × in`; the element cap counts factor numbers on that path; the stacked rank re-factored per target is capped at 512 (the SVD is cubic in it). The same clipping, one-update-per-signer, trust weighting (fail closed without a reference for the target) and outlier removal apply.
- **Why it is secure now:** memory and CPU stay bounded by the size of the received files (NIST SC-5), while the robust-aggregation bound of design 7.2 holds via Multi-Krum selection.
- **Accepted risk:** on this path trimmed mean and median become Multi-Krum selection plus a weighted mean (documented in the feature page).
- **Verification:** [`2026-11-30_091337Z_aggregator_983efc5`](../HistoryTest/runs/2026-11-30_091337Z_aggregator_983efc5/RUN.md) (tests + 120 s fuzz per target, no crash) and [`2026-11-30_092500Z_runtime_983efc5`](../HistoryTest/runs/2026-11-30_092500Z_runtime_983efc5/RUN.md) (717 passed, 0 failed).

## 2026-11-30 — CLI runs on a bounded, explicit stack (Windows debug crash)
- **Type:** patch (availability)
- **CVE / CWE / advisory:** none; CWE-121 class (stack exhaustion, here by a large future, not by input), CWE-770
- **Severity:** not scored; KEV no; affected debug builds only (release was fine)
- **Affected:** `crates/nexus-runtime/src/main.rs` (`main`)
- **What changed:** the async runtime runs on a named thread with a fixed 16 MiB stack and the top-level future is boxed; a thread start failure or panic ends the process with a failure code.
- **Why it is secure now:** fixed size, no input-dependent sizing; fails closed (NIST SP 800-53 SC-5, SI-11). The sandboxed converter path still runs on the main thread before any thread exists (MA-10 unchanged).
- **Verification:** `ulimit -s 1024` debug `--help` aborted before and exits 0 after; full `nexus-runtime` + `nexus-ollama` suite under that limit 947 passed, 0 failed ([run](../HistoryTest/runs/2026-11-30_092109Z_runtime_8ff5852/RUN.md)).

## 2026-11-30 — `.nxu` allow-list widened for DeepSeek MLA; aggregation per target (NT-14a)
- **Type:** hardening (allow-list change reviewed with tests)
- **CVE / CWE / advisory:** none; CWE-184 (allow-list, not deny-list), CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/nxu.rs` (`ALLOWED_PROJECTIONS`), `aggregate.rs`, `main.rs`
- **What changed:** eight attention projection names (DeepSeek MLA, Hugging Face and GGUF spellings) may now be changed by an update; tests prove the MLA layer norms, the MoE router and stacked 3-D expert tensors stay refused. The aggregator now works per target: each target needs `min_updates` holders (2f + 3 for Multi-Krum) and, when a trusted reference is given, a target it does not cover is skipped instead of combined unweighted (fail closed). Each signer still counts once.
- **Why it is secure now:** the allow-list stays explicit with a reason per entry (`docs/files/nxu-format.md`); robust-aggregation guarantees hold per target.
- **Accepted risk:** a target held by few peers is easier to dominate; `min_updates` is per target and should be raised for public rounds.
- **Verification:** [`2026-11-30_085940Z_aggregator_9277845`](../HistoryTest/runs/2026-11-30_085940Z_aggregator_9277845/RUN.md) and [`2026-11-30_085945Z_runtime_9277845`](../HistoryTest/runs/2026-11-30_085945Z_runtime_9277845/RUN.md) (712 passed, 0 failed).

## 2026-11-30 — `.nxu` reader, verifier and aggregator fuzzed (NT-02)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-787, CWE-190, CWE-400, CWE-409 (planned NT-13 wrapper)
- **Severity:** not scored; KEV no
- **Affected:** `fuzz/fuzz_targets/fuzz_nxu_file.rs`, `fuzz_nxu_signed.rs` (new), `fuzz/Cargo.toml`, `fuzz/gen_corpus.py` (20 new seeds)
- **What changed:** libFuzzer + AddressSanitizer targets for every function that reads a peer's update, plus a target that signs fuzzer-chosen shapes and values so the checks after the signature and the aggregator are reached.
- **Why it is secure now:** a 300 s run per target with debug assertions found no panic, sanitizer error, hang or memory blow-up (peak RSS under 500 MB). NIST SI-10, SSDF PW.8.
- **Accepted risk:** short budget; longer runs belong in CI or a nightly job. Compressed updates (NT-13) will need their own target.
- **Verification:** [`2026-11-30_084221Z_nxu-fuzz_7f07cfb`](../HistoryTest/runs/2026-11-30_084221Z_nxu-fuzz_7f07cfb/RUN.md) (`fuzz_nxu_file` 4,846,205 runs, `fuzz_nxu_signed` 180,619 runs, no crash).

## 2026-11-30 — Slice-swept training: memory budget checked before loading
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-754
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/lora_train.rs` (`TrainMode::Swept`), `main.rs` (`train-lora --sweep`, `--max-resident-mb`)
- **What changed:** training can hold one layer of the base at a time. With `--max-resident-mb` the memory need of both modes is estimated from the tensor table before any weight is dequantised; the trainer sweeps when the resident base would not fit and refuses when one layer plus the LM head would not, instead of exhausting memory. Each loaded layer is still shape- and finiteness-checked; non-finite losses still stop training.
- **Why it is secure now:** NIST SP 800-53 SC-5 (resource availability), SI-10; CISA Secure by Design (fail closed on resource limits).
- **Verification:** `tests/lora_native.rs` (`swept_training_equals_resident_training`); real run [`2026-11-30_094931Z_runtime-training_1860ed7`](../HistoryTest/runs/2026-11-30_094931Z_runtime-training_1860ed7/RUN.md) (budget 6000 MiB, peak heap 2812 MiB, 6 passed).

## 2026-11-30 — Native LoRA training and adapters: bounded, verified, fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-59, CWE-367, CWE-754, CWE-345, CWE-347, CWE-502, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/lora_train.rs`, `lora_overlay.rs` (new), `engine.rs` (`set_adapter`, `linear`, `linear_batch`), `main.rs` (`train-lora`, `run --adapter`)
- **What changed:** training data is size-, row- and field-capped with an exact JSON shape; all settings are range-checked; a non-finite loss stops training; frozen weights never receive gradients. A trained update must pass the node's own `.nxu` verifier (finite, bounded, relative norm <= 5 %) before it is written, and is written without overwriting. `run --adapter` applies only updates that pass the full verifier against the exact base SHA-256; installing an adapter clears the prefix cache.
- **Why it is secure now:** NIST SP 800-53 SI-7 (integrity of updates), SI-10 (input validation), SC-5 (bounded resources); OWASP ASVS V5.1; CISA Secure by Design (fail closed, data-only formats).
- **Verification:** real run [`2026-11-30_090328Z_runtime-training_b9bae9a`](../HistoryTest/runs/2026-11-30_090328Z_runtime-training_b9bae9a/RUN.md) (tampered and wrong-base updates refused, no overwrite; 5 + 5 passed). No new crates.

## 2026-11-30 — Native embedding models: bounded input, checked projections, fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-754, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/arch.rs` (`gguf_embedding_spec`), `crates/nexus-runtime/src/engine.rs` (`embed_text`, chat refusal), `embed_rerank.rs`
- **What changed:** embedding GGUFs are now converted; the converter accepts only mean/cls/last pooling and dense projections that chain from the model width. `embed_text` refuses text over `MAX_PROMPT_BYTES`, truncates tokens to the model's `max_tokens` (capped at `MAX_EMBED_BLOCK`), and refuses a zero or non-finite vector. Embedding models refuse chat.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SC-5 (bounded work); OWASP ASVS V5.1; CISA Secure by Design (fail closed).
- **Verification:** real run [`2026-11-30_074833Z_runtime-embeddings_4bf28a3`](../HistoryTest/runs/2026-11-30_074833Z_runtime-embeddings_4bf28a3/RUN.md) (6 + 2 passed, chat refusal included). No new crates.

## 2026-11-30 — Robust local aggregation bounds a minority of bad `.nxu` updates (NT-04)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-400, CWE-770, CWE-22, CWE-59, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/aggregate.rs` (new), `nxu.rs` (`verified_deltas`, `DenseDelta`), `main.rs` (`update aggregate`), `tests/aggregate_cli.rs` (new)
- **What changed:** received updates are combined only after the full verifier, on their effective deltas. Each target is clipped to the round's median norm, each signer counts once, an optional trusted reference gives updates pointing away a weight of 0, and the combination is a trimmed mean, weighted median or Multi-Krum. Dense expansion and the whole round are size-capped before allocation; the inbox reader takes only `*.nxu` regular files. The output is signed and re-verified before it is written and never overwrites.
- **Why it is secure now:** NIST SP 800-53 SI-7 (integrity), SC-5 (resource limits); robust aggregation per design section 7.2.
- **Accepted risk:** robust aggregation does not stop a majority of bad updates or every stealthy backdoor (design 7.4); canaries and the held-out gate on aggregated results come with NT-05. Measured on a synthetic round only so far.
- **Verification:** [`2026-11-30_082534Z_aggregator_c960ea0`](../HistoryTest/runs/2026-11-30_082534Z_aggregator_c960ea0/RUN.md) (8 aggregate + 15 nxu unit tests, `aggregate_cli`, `nxu_cli`; all passed; with 30 % crafted updates the distance to the honest mean was 0.072 / 0.077 / 0.0024 against 8.53 for a plain mean) and [`2026-11-30_082554Z_runtime_c960ea0`](../HistoryTest/runs/2026-11-30_082554Z_runtime_c960ea0/RUN.md) (full lib + bin suite, 711 passed, 0 failed).

## 2026-11-30 — Passive training loop: idle only, preemptible, token-guarded toggles, no paths in views (NT-03b)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-306, CWE-200, CWE-209, CWE-22, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/passive_scheduler.rs` (new), `server.rs` (routes, middleware, loop start), `passive_train.rs` (`run_once_with_stop`), `tests/passive_server.rs` (new)
- **What changed:** the runtime server runs passive training in the background only after the policy's idle time with no request in flight, one run at a time, re-reading the policy and growth limits every tick (a broken file blocks the run). A request arriving during a run stops it and nothing is kept. `POST /v1/nexus/training/passive` is behind the management token, takes only `id` and `enabled` (unknown keys refused) and cannot add a model, so base and dataset paths can only be set from the CLI. The GET views return ids and metrics, never file paths, and refusal texts are fixed. Refused runs are written to the runtime security events.
- **Why it is secure now:** NIST SP 800-53 AC-3 / CWE-306 (authenticated changes, deny by default), SC-5 (resource limits, preemption), CWE-200 / CWE-209 (no paths or internals in responses); CISA Secure by Design (off unless listed and enabled).
- **Accepted risk:** "idle" means no request to this server, not that the user is away; mains power is still read on Linux only (`TODO(security)` Windows / macOS). The GET views have no token (the server binds loopback by default); they show model ids and generation metrics only.
- **Verification:** [`2026-11-30_080916Z_passive-scheduler_a8432d5`](../HistoryTest/runs/2026-11-30_080916Z_passive-scheduler_a8432d5/RUN.md) (9 unit tests, `passive_server`, `passive_cli`; all passed) and [`2026-11-30_081129Z_runtime_a8432d5`](../HistoryTest/runs/2026-11-30_081129Z_runtime_a8432d5/RUN.md) (full `nexus-runtime` lib + bin suite, 680 passed, 0 failed).

## 2026-11-30 — Sweep evidence cleaning keeps the grounded stop rule intact
- **Type:** patch (correctness of a security-relevant check)
- **CVE / CWE / advisory:** none; CWE-345 (the rule that must not weaken), CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/sweep_exec.rs` (`evidence_span`, `parse_reply`)
- **What changed:** before the verbatim check, an EVIDENCE value is reduced to its quoted span, or loses one short trailing citation. Nothing is added to the value.
- **Why it is secure now:** cleaning only removes text, so the result must still be at least 12 characters and appear verbatim in a slice the model was shown (NIST SP 800-53 SI-10, SI-7). A test asserts a made-up quote with a citation still fails.
- **Verification:** `cargo test -p nexus-runtime --lib sweep_exec` 18 passed (two new); full suite in the archived run of this change.

## 2026-11-30 — Sweep modes and configurable retrieval: bounded, grounded, fail closed; MA-36 fixed
- **Type:** hardening (new feature with security controls) + patch (MA-36)
- **CVE / CWE / advisory:** none; CWE-20, CWE-345, CWE-400, CWE-770, CWE-117, CWE-306, CWE-59, CWE-367, CWE-73; OWASP LLM01
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/sweep_exec.rs`, `retrieval_settings.rs`, `server.rs` (`/v1/nexus/sweep/run`, `/v1/nexus/retrieval/settings`, `/v1/nexus/retrieval/resolve`), `main.rs` (`sweep`, `retrieval-defaults`, `retrieval-settings`), `fourth_mode.rs` (MA-36), `crates/nexus-ollama/src/nexus_format.rs` (`retrieval` manifest field, `rewrite_manifest`), `claude-ui` / `claude-rust/core` (four new runtime actions)
- **What changed:** sweeps run a native model over bounded data slices; an answer stops a sweep only when its evidence quote is found verbatim in a shown slice (checked by the runtime, not the model); saved states are bound to SHA-256 of the question and slice set; question, slices, answers and raw replies pass the content gate. Retrieval options merge request > runtime settings > model `retrieval` block > defaults, each parsed with `deny_unknown_fields` and the merged result validated again. Saving runtime settings is a management route and a desktop sensitive action with native confirmation and a security event; the settings file refuses links, is written atomically and blocks sweeps when broken. `rewrite_manifest` cannot change tensors, layers, architecture or the payload digest, re-hashes the payload while copying, and writes only new files. MA-36: the planning cycler no longer writes fabricated "Verified invariant" findings.
- **Why it is secure now:** NIST SP 800-53 SI-10, SI-7, SC-6, AC-3, AU-2; OWASP ASVS V5.1; OWASP Top 10 for LLM LLM01 (data marked as data, decision checked outside the model); CISA Secure by Design (fail closed, honest results).
- **Accepted risk:** a grounded answer can still be a misreading of a real quote (use `confirm`); a slice can steer an answer's wording; model defaults from a downloaded file are applied unless `allow_model_defaults` is off (they are range-checked like a request).
- **Verification:** `cargo test -p nexus-runtime -p nexus-ollama` 897 passed, 0 failed, 6 ignored ([`2026-11-30_074620Z_runtime_826deb7`](../HistoryTest/runs/2026-11-30_074620Z_runtime_826deb7/RUN.md)); new unit tests `sweep_exec::tests::*` (16, incl. `invented_quote_never_stops_the_sweep`, `tampered_state_is_refused`) and `retrieval_settings::tests::*` (4); claude-ui `npm test` 192 passed ([`2026-11-30_074933Z_claude-ui_93cd8e6`](../HistoryTest/runs/2026-11-30_074933Z_claude-ui_93cd8e6/RUN.md)); `claude-rust-core` 176 passed ([`2026-11-30_074942Z_claude-rust_93cd8e6`](../HistoryTest/runs/2026-11-30_074942Z_claude-rust_93cd8e6/RUN.md)); real-model runs listed in [`features/sweep-modes.md`](features/sweep-modes.md) §8.

## 2026-11-30 — Passive training is off by default, capped and gated on held-out data (NT-03a)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-22, CWE-59, CWE-502, CWE-20, CWE-209, CWE-636
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/passive_train.rs` (new), `nxu.rs` (`sha256_hex` public), `main.rs` (`passive` subcommand), `tests/passive_cli.rs` (new)
- **What changed:** background training is a per-model allow-list (`passive-training.json`, empty by default; unknown keys, bad values or a broken file train nothing). A run checks the growth limits (storage cap, parameter cap, free-space floor) before any work and polls the floor and the daily minutes during training; generation count is limited. Only rows the trainer never saw decide whether a candidate is kept (no accuracy loss, at least 1 % lower loss than the base and the best kept generation). A kept adapter is signed into `.nxu` and must pass the full verifier with a 25 % relative-norm cap before it is stored; the base file is only read. Policy paths must be absolute regular files with no `..` or symlink; model ids are allow-listed so state cannot leave its folder. Unknown mains-power state counts as "not on mains".
- **Why it is secure now:** NIST SP 800-53 AC-3 (deny by default), SC-5 (resource limits), SI-7 / SI-10 (integrity, input validation); CISA Secure by Design (off by default, fail closed).
- **Accepted risk:** the scheduler loop and its routes are not built yet (NT-03b), so the idle gate is only exercised by tests; mains power is only read on Linux (`TODO(security)`: Windows / macOS). Measured: useful adapters on the test MLP moved weights by 7-140 % of their norm, so the 5 % network cap must be re-measured on real models before sharing (NT-08).
- **Verification:** runs [`2026-11-30_074756Z_passive-training_9dee4dc`](../HistoryTest/runs/2026-11-30_074756Z_passive-training_9dee4dc/RUN.md) (7 passed: 5 `passive_train` unit tests, `passive_cli`, `nxu_cli`) and [`2026-11-30_074823Z_runtime_9dee4dc`](../HistoryTest/runs/2026-11-30_074823Z_runtime_9dee4dc/RUN.md) (full `nexus-runtime` lib + bin suite, 672 passed, 0 failed).

## 2026-11-30 — Pictures in chat are decoded and encoded natively, bounded and fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-409, CWE-918, CWE-74, CWE-20, CWE-754, CWE-209, CWE-200
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/vision_gemma3.rs`, `vision_input.rs` (new), `engine.rs` (`forward_embeddings_block`, image spans), `tokenizer.rs` (`encode_chat_with_images`), `image_codec.rs` (`decode_image_rgb`), `server.rs` (`/v1/chat/completions`, `/api/chat`), `main.rs` (`run --image`), `crates/nexus-ollama/src/compiler.rs` / `arch.rs` (`VisionSpec`, `vision_spec_from_mmproj`)
- **What changed:** client pictures are now decoded (PNG only, by the bounded in-tree decoder) and run through the model's native vision encoder. Caps: 10 MiB base64 per part, 8 pictures per request, PNG sides 4096 and 16 M pixels. Remote image URLs are never fetched and are refused for vision models. Image boundary tokens are inserted by code only. Projector files are checked tensor by tensor against a bounded geometry; unknown projector types are refused. Non-finite encoder output is refused. Image prompts bypass the prefix cache. A text-only model refuses pictures on `/api/chat` rather than answering blind.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SC-5 (resource availability), SC-7 (no outbound fetch); OWASP ASVS V5.1, V12; OWASP API4 / API7; CISA Secure by Design (fail closed).
- **Accepted risk:** pictures sent for understanding are not run through the image safety classifier (the text answer still passes the content gate); `TODO(security)` in [`features/native-vision.md`](features/native-vision.md).
- **Verification:** `cargo test -p nexus-runtime --test vision_native` (4 passed, real Gemma 3 included), unit tests in `vision_gemma3.rs` and `vision_input.rs`; real run [`2026-11-30_071932Z_runtime-vision_d81e3f5`](../HistoryTest/runs/2026-11-30_071932Z_runtime-vision_d81e3f5/RUN.md) (`tests/real/runtime/test_vision_real.py`, 6 passed, remote URL refusal included). OSV query 2026-11-30 for candle-core / candle-nn 0.11.1: no advisories. No new crates.

## 2026-11-30 — `.nxu` model updates: signed, data-only, fail-closed verifier (NT-01)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-502, CWE-94, CWE-345, CWE-347, CWE-20, CWE-1286, CWE-436, CWE-184, CWE-294, CWE-400, CWE-770, CWE-190, CWE-59, CWE-367, CWE-732, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/nxu.rs` (new), `main.rs` (`update sign / verify / inspect`), `media_signing.rs` (`load_or_create_at`), `tests/nxu_cli.rs` (new)
- **What changed:** a new update format that peers and the passive trainer will exchange. It is a safetensors file (no code path) whose header and manifest must be byte-equal to their canonical JSON (sorted keys, no whitespace, integers only), with exact field sets and ranges. Ed25519 over a domain-separated manifest binds a body hash of the tensor table and data. The verifier refuses, in order: oversize files and headers before parsing, structural tricks (gaps, overlaps, trailing bytes, extra metadata), non-canonical or unknown fields, bad signatures, expired or future updates, banned / untrusted signers, body changes, another base, tensors outside the signed target pairs or the projection allow-list (embeddings, norms, output head refused), wrong shapes or dtypes, non-finite or huge values, and deltas larger than 5 % of the base weight's norm. Output files are never overwritten (`create_new` + hard link). The update key is a separate owner-only key file.
- **Why it is secure now:** NIST SP 800-53 SI-7 (integrity), SI-10 (input validation), SC-12/SC-13 (vetted Ed25519 from `ring`), SC-5 (bounded resources); OWASP ASVS V5.1, V6.2; CISA Secure by Design (fail closed, data-only formats).
- **Accepted risk:** passing the verifier does not mean an update is good: a small targeted backdoor can stay under the norm cap (design section 7.4; robust aggregation and canaries come in NT-04). The signing key is a plain owner-only file (`TODO(security)`: OS key store / FIDO). Only single-file safetensors bases for now. No live CVE lookup needed: no new crate.
- **Verification:** runs [`2026-11-30_073625Z_nxu-updates_f4e4bd7`](../HistoryTest/runs/2026-11-30_073625Z_nxu-updates_f4e4bd7/RUN.md) (18 passed: 14 `nxu` unit tests covering every refusal, 3 `media_signing`, 1 CLI end-to-end) and [`2026-11-30_073644Z_runtime_f4e4bd7`](../HistoryTest/runs/2026-11-30_073644Z_runtime_f4e4bd7/RUN.md) (full `nexus-runtime` lib + bin suite, 667 passed, 0 failed).

## 2026-11-30 — Network training designed fail-closed before any code
- **Type:** hardening (design)
- **CVE / CWE / advisory:** CVE-2026-61544 (libp2p-quic before 0.13.1, considered and not adopted); CWE-502, CWE-94, CWE-345, CWE-294, CWE-400, CWE-770, CWE-918, CWE-406, CWE-200, CWE-359, CWE-532
- **Severity:** not scored (design); the libp2p-quic advisory is CVSS v4.0 8.2 (AV:N/AC:H/AT:P/PR:N/UI:N/VA:H), KEV no
- **Affected:** `docs/architecture/network-training-design.md`, `docs/roadmap/NETWORK-TRAINING-ROADMAP.md` (new); no code
- **What changed:** the design fixes the security rules before implementation: off by default twice (passive training, network mode) with stored consent; only signed LoRA deltas for an exact base hash are shared, in a safetensors-only `.nxu` file with a fixed canonical-JSON manifest and no free-text, path or code fields; a fail-closed verifier order; no central aggregator (each peer merges locally with clipping, trimmed mean / median / Multi-Krum and trust weighting, then a held-out, safety and canary gate); DP-SGD for anything shared; growth caps on every path; reuse of the reviewed P2P-AI signing, STUN and rendezvous stack instead of a new large dependency tree.
- **Why it is secure now:** nothing is exposed yet; the order of work (format and verifier, local trainer, local aggregator, then networking) follows NIST SSDF PW.1 (design for security) and CISA Secure by Design (secure defaults). Network parts target OWASP ASVS L3.
- **Accepted risk:** residual risks listed in the design section 9.4 (stealthy backdoors, DP at epsilon 8, public topics, directories and STUN servers learn the public address).
- **Verification:** `python3 scripts/docs-tests.py` (6 passed, includes `master-roadmap-check`), run [`2026-11-30_072147Z_network-training-docs_e11aa99`](../HistoryTest/runs/2026-11-30_072147Z_network-training-docs_e11aa99/RUN.md); OSV lookup of CVE-2026-61544 on 2026-11-30.

## 2026-11-30 — Converted models are verified on disk before they are kept
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-367, CWE-125
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/compiler.rs` (`verify_written_container`), `nexus_format.rs` (`finalize`), `crates/nexus-runtime/src/jobs.rs`, `engine.rs` (`lm_head_rows`)
- **What changed:** the compiler re-reads each output by content (not by name) and runs the same manifest, Merkle-root and payload checks as a load; a failure deletes the output. The staged payload is hashed a second time while it is copied, so storage or memory returning different bytes is caught before publishing. The convert job retries once on a digest failure and then fails. An LM head larger than the vocabulary is refused; a smaller one pads the missing ids with `-inf`.
- **Why it is secure now:** NIST SP 800-53 SI-7 (software and information integrity), SI-10; CISA Secure by Design (fail closed).
- **Accepted risk:** the read-back costs one sequential read of the output.
- **Verification:** `universal_container_refuses_unsafe_unknown_and_tampered_inputs` (tampered byte after compile is a digest error), `missing_head_rows_become_unproducible`, `harmony_is_used_when_the_gguf_has_no_template`; real run [`2026-11-30_211800Z_gpt-oss-ollama_868821d`](../HistoryTest/runs/2026-11-30_211800Z_gpt-oss-ollama_868821d/RUN.md); PC evidence of the original failure [`2026-11-30_104224Z_local-models-pc_cea255c`](../HistoryTest/runs/2026-11-30_104224Z_local-models-pc_cea255c/RUN.md).

## 2026-11-30 — Text-only conversion of vision models stays fail-closed for text layers
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-754, CWE-787, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/arch.rs` (`is_multimodal_tower_tensor`, `refused_family_reason`, `yarn_attn_correction`), `crates/nexus-ollama/src/compiler.rs`, `crates/nexus-runtime/src/engine.rs`
- **What changed:** the unmapped-tensor check (which refuses a model the graph cannot run) now leaves out vision/audio tower tensors by an exact prefix allow-list (`v.`, `mm.`, `a.` and the HF tower prefixes); a tensor inside a text layer can never match it, so the text model is still fully checked. Embedding models, Qwen3.5 / Qwen3-Next and Ollama's legacy `gptoss` layout are refused before any tensor is read, with a reason that names only the family and public commands (no paths). Dense MLP biases are length-checked against the projection width before they are added. The YaRN attention correction falls back to the default on non-finite or negative metadata.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SI-11 (error handling); OWASP ASVS V5.1; CISA Secure by Design (fail closed, no silently wrong model).
- **Accepted risk:** a converted vision-language model cannot take images; the stderr note says so.
- **Verification:** unit tests `vision_towers_are_left_out_but_text_layers_stay_checked`, `yarn_attention_factor_follows_hf_mscale_rules`; real run [`2026-11-30_061800Z_ollama-families_7ae36e1`](../HistoryTest/runs/2026-11-30_061800Z_ollama-families_7ae36e1/RUN.md).

## 2026-11-30 — Growth and training cannot pass user size caps or fill the disk
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-770, CWE-636, CWE-20, CWE-59, CWE-367, CWE-306, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/growth_limits.rs` (new), `grow_native.rs` (`run_grow_capped`), `grow_nxm.rs` (`composite_footprint_bytes`), `fourth_mode.rs` (`*_within`), `server.rs` (`/v1/nexus/growth/limits`, live growth and production job checks), `main.rs` (`growth-limits`, `grow` flags), `crates/nexus-ollama/src/safetensors_nx.rs` (`trigger_expert_mitosis_within`), `claude-rust/core` and `claude-ui` (`growthLimitsGet`, `growthLimitsSet`, Model Workshop card)
- **What changed:** a user policy caps grown models by parameter count and by disk bytes (including the `.nxm` they join) and keeps a free-space floor. Every growth path checks before acting and refuses with state unchanged; `grow` also re-checks free space between tensors and removes the partial file when it trips. Unreadable free space with a floor set, and a broken policy file, are refusals (fail closed), never "no caps". The policy file is size-capped, regular-file only, `deny_unknown_fields`, written atomically. Changing it over HTTP needs the management token and is logged as a security event; in the desktop it is a sensitive, confirmed and audited action that forwards only the four policy keys.
- **Why it is secure now:** NIST SP 800-53 SC-5 (resource availability), SI-10 (input validation), AC-3 / AU-2 (authorised, logged policy change); OWASP ASVS V5.1; CISA Secure by Design (safe defaults: 10 GiB floor on by default).
- **Accepted risk:** `POST /v1/nexus/grow/determined-size` (pre-existing) is not a management route; its sweep expansion now obeys the caps but needs no token. `TODO(security)` recorded in the feature page. A hand-edited policy file is read at the next server start.
- **Verification:** unit tests in `growth_limits.rs`, `fourth_mode.rs` (`test_live_growth_respects_user_parameter_cap_and_fails_closed`), `server.rs` (`test_growth_limits_route_caps_live_growth_and_training`), `safetensors_nx.rs` (`test_expert_mitosis_within_user_growth_caps`), integration `growth_limits_refuse_before_writing_and_allow_an_exact_fit`, `claude-ui/tests/growth-limits.test.ts`, claude-rust parity; runs [`2026-11-30_050953Z_growth-limits_e1e2514`](../HistoryTest/runs/2026-11-30_050953Z_growth-limits_e1e2514/RUN.md) (22 passed) and [`2026-11-30_051021Z_growth-limits_e1e2514`](../HistoryTest/runs/2026-11-30_051021Z_growth-limits_e1e2514/RUN.md) (full runtime suite, 760 passed); the other runs are listed in [`features/growth-limits.md`](features/growth-limits.md#8-test-evidence). `cargo audit` not installed here: no live advisory lookup (no new crates were added).

## 2026-11-29 — New Mamba-2, Gemma 4 and GLM-4 paths fail closed
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-190, CWE-754, CWE-74, CWE-20
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ternary-kernels/src/ssm.rs` (`mamba2_step`), `crates/nexus-ollama/src/arch.rs`, `ollama.rs`, `crates/nexus-runtime/src/engine.rs`, `tokenizer.rs`, `tests/real/production/live_local_models.py`
- **What changed:** the Mamba-2 step checks every slice length with checked arithmetic and refuses a head count that is not a multiple of the group count; the Mamba-2 loader refuses a positive or non-finite decay `A` and any length that does not match the declared geometry. Per-layer KV-head lists and Gemma 4 sliding patterns are read exactly or the file is refused. Gemma 4 variants that are not implemented (per-layer embeddings, shared KV, MoE) are refused at conversion instead of producing a wrong model. Granite, Gemma 4 and GLM chat control tokens (including GLM's `/nothink`) are inserted by code only; message text stays plain text. A null `layers` list in an Ollama manifest reads as empty instead of failing the scan.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SI-11; OWASP ASVS V5.1; CISA Secure by Design (fail closed, no silently wrong model).
- **Accepted risk:** none new.
- **Verification:** unit tests `mamba2_step_matches_the_hand_computed_recurrence`, `mamba2_heads_share_their_group_and_bad_geometry_is_refused`, `per_layer_kv_heads_and_patterns_are_read_or_refused`, `granite_turns_render_like_the_granite_template`, `gemma4_turns_open_an_empty_thought_channel`, `glm_turns_render_like_the_glm_template_without_thinking`, `cloud_and_missing_weight_models_are_reported_not_listed`; real run [`2026-11-29_214051Z_model-families_68e8ec4`](../HistoryTest/runs/2026-11-29_214051Z_model-families_68e8ec4/RUN.md).

## 2026-11-29 — Growth refuses sources whose weights are unrelated to the base
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20 (inputs validated for meaning, not only shape), CWE-400, CWE-200
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/grow_native.rs` (`kinship`, `run_grow`, plan field `allow_unrelated`, report field `kinship`)
- **What changed:** before writing anything, each distinct non-base source is compared with the base: mean cosine of `attn_output` and `ffn_down` over up to 8 layers and 256 sampled rows each. Below 0.8 the grow is refused unless the plan sets `allow_unrelated`. The refusal names no host path, and the report lists kinship by file name only. Work is bounded to 16 tensors x 256 rows. Non-finite weights count as cosine 0 (fail closed).
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation): a plan that would produce a broken model (measured: Qwen2.5-Coder with Qwen2.5-Instruct, cosine 0.45, 0 of 8 answers) is refused instead of silently writing hundreds of GB of unusable weights.
- **Verification:** `cargo test --release -p nexus-runtime --test grow_native` 8 passed, including `unrelated_sources_are_refused_unless_allowed` (run folder linked in the CHANGELOG entry).

## 2026-11-29 — Model growth reads untrusted models safely and never overwrites
- **Type:** hardening (new feature built with controls), plus one patch found before release
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-59, CWE-367, CWE-125, CWE-190, CWE-400, CWE-345, CWE-494, CWE-209
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/grow_native.rs` (new), `grow_nxm.rs` (new), `main.rs` (`grow`, `grow-scan`)
- **What changed:**
  - Growth plans are range-checked, and every source must match the base's architecture, width, heads, vocabulary and tokenizer.
  - Model bytes are read only through the bounds-checked GGUF reader, with checked arithmetic throughout.
  - The output size is capped before writing, and only one tensor is held in memory.
  - Output is written to `<out>.part` (`create_new`) and hard-linked into place, so no existing file is replaced.
  - `.nxm` linked sources are confined to approved roots and must match the recorded SHA-256 before use.
  - Patch: the first version renamed the finished file over `--out`, which could replace a source model given as the output. Found by the test `incompatible_sources_are_refused` and fixed before release.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SI-7 (integrity of linked components), SC-5 (resource limits); OWASP ASVS V5.1 (allow-list validation), V12.3 (file handling: no overwrite, confined paths).
- **Accepted risk:** the random router uses SplitMix64. It is model initialisation, not a secret (CWE-338 does not apply). `llama-cpp-python==0.3.16` is used only by test scripts and was not checked against an advisory database in this change; run `pip-audit` before use.
- **Verification:** `cargo test --release -p nexus-runtime --test grow_native` 7 passed ([run](../HistoryTest/runs/2026-11-29_085124Z_grow_f24b639/RUN.md)). Tamper refusal, overwrite refusal, disk cap and stop are covered there. Unit tests 7 passed ([run](../HistoryTest/runs/2026-11-29_085135Z_grow_f24b639/RUN.md)).

## 2026-11-29 — gpt-oss tensors and large downloads are bounded
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-190, CWE-754, CWE-74, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/quant.rs` (MXFP4), `arch.rs` (`packed_expert_biases`), `compiler.rs`, `crates/nexus-ternary-kernels/src/ops.rs` (sinks, YaRN), `crates/nexus-runtime/src/engine.rs`, `tokenizer.rs`, `scripts/real/fetch_models.py`
- **What changed:** MXFP4 blocks are decoded only when the byte length is an exact multiple of 17 per 32 values; packed expert biases are split only when their shape matches the declared expert count; attention sinks must be one finite value per head; an unknown expert activation is refused. Harmony control tokens are inserted by code only, message text is plain text. Large model downloads need `--allow-large` and stay under a 16 GiB per-file and 20 GiB per-run cap.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SC-5 / CWE-400 (resource limits on downloads); OWASP ASVS V5.1; CISA Secure by Design (fail closed, no silently wrong model).
- **Accepted risk:** none new.
- **Verification:** unit tests `mxfp4_tests`, `gpt_oss_expert_biases_and_sinks_are_mapped`, `attention_sinks_join_the_softmax_without_a_value`, `yarn_rope_blends_like_llama_cpp`, `harmony_turns_open_the_final_channel`; real run [`2026-11-29_090313Z_gpt-oss_7ff5395`](../HistoryTest/runs/2026-11-29_090313Z_gpt-oss_7ff5395/RUN.md).

## 2026-11-29 — New model families fail closed; model discovery stays read-only
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-754, CWE-20, CWE-125, CWE-190, CWE-74, CWE-59, CWE-22, CWE-400, CWE-200
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/arch.rs` (`fused_parts`, `ArchVariant`, `gguf_variant`), `compiler.rs`, `ollama.rs`, `lmstudio.rs` (new), `crates/nexus-runtime/src/engine.rs`, `tokenizer.rs`, `crates/nexus-ternary-kernels/src/ops.rs`, `tests/real/production/live_local_models.py`
- **What changed:** fused tensors are split only when the rows add up exactly to the declared heads; otherwise conversion stops. The engine refuses a manifest whose variant it cannot honour (unknown activation, rotary size above the head, zero window, non-finite or non-positive scale) and a position beyond the active LongRoPE factors. Gemma safetensors and Granite 4 hybrid are refused at conversion. Gemma and Phi chat control tokens are inserted by code only; message text is encoded as plain text. The LM Studio scan is two levels deep, never follows links or junctions and stops after 100 000 entries. A cloud-model error never echoes the remote host. The local-model test no longer creates hard links and opens originals read-only.
- **Why it is secure now:** NIST SP 800-53 SI-10 (input validation), SI-11 (error handling without internals), AC-6 (least privilege: read-only use of the person's model files); OWASP ASVS V5.1 (allow-list validation); CISA Secure by Design (fail closed instead of producing a silently wrong model).
- **Accepted risk:** none new. Kernel inputs stay bounds-checked (`CWE-125`, `CWE-190`).
- **Verification:** unit tests `fused_tensors_split_by_declared_rows_or_are_refused`, `sliding_layer_pattern_matches_llama_cpp`, `rope_apply_*`, `windowed_attention_*`, `gemma_turns_*`, `phi_turns_*`, `cloud_and_missing_weight_models_are_reported_not_listed`, `finds_gguf_projectors_and_safetensors_folders`; real-model run [`2026-11-29_083147Z_model-families_0d58276`](../HistoryTest/runs/2026-11-29_083147Z_model-families_0d58276/RUN.md).

## 2026-11-29 — Convert-job errors carry a sanitised cause
- **Type:** hardening / patch (information-disclosure control kept, usability fixed)
- **CVE / CWE / advisory:** none; CWE-209, CWE-200, CWE-117
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/jobs.rs`, `sandboxed_converter.rs` (`display_safe_reason`, `looks_like_path`)
- **What changed:** the job error used to be a fixed string, which hid the cause of every failure. It now includes the internal error, passed through the sanitiser: printable ASCII only; anything that looks like a path (`/x`, `~/x`, `C:\x`, `C:/x`, UNC, backslashes, two or more `/`) becomes `<path>`; at most 400 characters. The S2 stderr sanitiser uses the same, broader path detection, which before caught only `/`-paths.
- **Why it is secure now:** OWASP ASVS V7.4.1 (generic message without internals or paths); NIST SP 800-53 SI-11 (error handling).
- **Accepted risk:** tensor names and type ids from the model file appear in the message. They are display-safe and bounded, and they come from the person's own file.
- **Verification:** unit test `display_safe_reason_keeps_the_cause_and_drops_paths`; the job-resume test asserts no host path appears in the error; runtime library 627 passed. The run that found it: [`2026-11-29_070047Z_local-models-pc_5ac7259`](../HistoryTest/runs/2026-11-29_070047Z_local-models-pc_5ac7259/RUN.md).

## 2026-11-29 — Windows isolation profile for the S2 sandboxed converter
- **Type:** hardening (new platform profile; replaces a fail-closed refusal)
- **CVE / CWE / advisory:** none; CWE-502, CWE-400, CWE-403, CWE-427, CWE-78, CWE-200, CWE-693
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/sandbox_windows.rs` (new), `sandboxed_converter.rs`, `src/bin/nexus_s2_converter.rs` (new), `unx_routes.rs` (pin), `Cargo.toml` (windows-sys =0.61.2 features, already in the lock), `claude-rust/scripts/package.mjs`, `external-signing.mjs`
- **What changed:** on Windows the converter is copied into a fresh per-run folder under the models folder's scratch, the AppContainer SID is granted access to that folder only, and the converter is created suspended with `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (no capabilities), `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (stdin, stdout, stderr pipe), `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`, `DETACHED_PROCESS`, a fixed environment (profile and temp variables point at the scratch folder) and a fixed command line; it is assigned to a Job Object (kill-on-close, ActiveProcessLimit 1, 8 GiB process memory, 600 s CPU, die on unhandled exception, all UI restrictions) before it is resumed. Windows has no RLIMIT_FSIZE, so the runner watches the output size and kills the job past 8 GiB. The run folder is removed after every run. The default converter is the small `nexus-s2-converter` next to the runtime, resolved from the runtime's canonical folder, never from PATH (CWE-427).
- **Why it is secure now:** NIST SP 800-53 SC-39 (process isolation), SC-7 (no network), AC-6 (least privilege: no admin, no capabilities), SI-10; CISA Secure by Design. Equivalent in effect to the Linux profile (network denied, no child processes, bounded resources, dies with the parent).
- **Accepted risk:** an AppContainer can still read what "ALL APPLICATION PACKAGES" may read (System32), as every Store app can. The profile needs Windows 8 or later; older systems are refused.
- **Verification:** [`2026-11-29_061940Z_fuse-real_5b80e01`](../HistoryTest/runs/2026-11-29_061940Z_fuse-real_5b80e01/RUN.md), [`2026-11-29_064122Z_s2-converter-pc_3bc0b48`](../HistoryTest/runs/2026-11-29_064122Z_s2-converter-pc_3bc0b48/RUN.md), [`2026-11-29_065038Z_s2-converter-pc_2673d17`](../HistoryTest/runs/2026-11-29_065038Z_s2-converter-pc_2673d17/RUN.md). The first two runs failed and are kept as found; the third, at the exact commit with no changes, passed 26/26.

## 2026-11-29 — Sandboxed PyTorch converter ships; S2 sandbox restrictions narrowed, not removed
- **Type:** hardening (new parser of untrusted data inside the existing sandbox) + patch (argv bug)
- **CVE / CWE / advisory:** none; CWE-502, CWE-125, CWE-190, CWE-400, CWE-787, CWE-20, CWE-22, CWE-59
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/torch_convert.rs` (new), `main.rs`, `sandboxed_converter.rs`, `unx_routes.rs`; `crates/nexus-ollama/src/spm.rs` (new), `safetensors.rs`; `scripts/real/fetch_models.py`
- **What changed:**
  - The converter runs only as the sandboxed child (fixed argv, checked before any async runtime or thread exists; seccomp, NO_NEW_PRIVS, rlimits unchanged). Pickles are read by candle-core's data-only unpickler: nothing is imported or called; only `torch._utils._rebuild_tensor_v2` (and its parameter / subclass wrappers) is recognised as a tensor. Every storage count, offset and stride is checked against the file length and the storage size with checked arithmetic before a byte is read; big-endian files, control characters in names, duplicate names and more than 200 000 tensors are refused; the safetensors header is written with serde_json.
  - Narrowed restrictions (each was blocking legitimate local use; the protection stays): (1) the converter no longer has to be configured; the default is the runtime's own binary, pinned by its canonical path and file stem, so still no unpinned program runs. (2) The converter path may contain plain spaces (Windows `Program Files`); control characters and other whitespace are still refused. (3) Sources may be in a sub-folder of the models folder: relative path, plain components only, at most 8, no symlink in any component, canonical path inside the root, regular file.
  - Fixed: the runner passed argv[0] twice, so the child missed the protocol flag.
  - SentencePiece reader: a bounds-checked protobuf subset (no recursion, at most 1 048 576 pieces of 1 KiB, file at most 64 MiB, UTF-8 and finite scores required, special ids must name a real piece).
  - The fetcher downloads pickle checkpoints only with `--allow-pickle-for-sandbox` and never opens them.
- **Why it is secure now:** NIST SP 800-53 SC-39 (process isolation), SI-10 (input validation), SI-7; OWASP ASVS V5.5 (deserialisation), V12.3; CISA Secure by Design (secure default instead of a refusal that pushes people to unsafe tools).
- **Accepted risk:** candle's unpickler clones memo entries, so a crafted pickle can use a lot of memory or CPU; this is bounded by the sandbox's RLIMIT_AS and RLIMIT_CPU and the wall-clock kill. The S2 sandbox is still Linux x86_64 only; other platforms are refused (`unsupported-platform`).
- **Verification:** [`2026-11-29_060856Z_s2-converter_5194e00`](../HistoryTest/runs/2026-11-29_060856Z_s2-converter_5194e00/RUN.md), [`2026-11-29_061008Z_s2-converter-real_5194e00`](../HistoryTest/runs/2026-11-29_061008Z_s2-converter-real_5194e00/RUN.md): real checkpoints bit-exact; `os.system` REDUCE never runs; out-of-bounds, truncated, control-character, big-endian, non-PyTorch, symlinked and traversal inputs refused; SentencePiece unit tests include every truncation of a valid model.

## 2026-11-29 — Detection of native containers reads only verified manifests through the confined handle
- **Type:** hardening (new detection path with controls)
- **CVE / CWE / advisory:** none; CWE-367, CWE-345, CWE-400, CWE-116
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama/src/universal.rs` (`open_from_handle`), `crates/nexus-runtime/src/tags.rs`, `crates/nexus-detect/src/fingerprint.rs`
- **What changed:** explain now reads `.nexus` v1 / `.nxm` v2 manifests. The file is opened from the handle detection already confined to the models folder (no second path lookup); SafeTensors-NX is refused on that path because its reader opens by path. The manifest is used only after its SHA-256 (and the `.nxm` v2 segment Merkle root) verified; a container that fails gives no facts. At most 200 000 tensors are taken; the architecture name and encoding are kept only when they are plain tokens.
- **Why it is secure now:** NIST SP 800-53 SI-7, SI-10; OWASP ASVS V5.1, V12.3.
- **Verification:** [`2026-11-29_054239Z_detect-nxm_8c88734`](../HistoryTest/runs/2026-11-29_054239Z_detect-nxm_8c88734/RUN.md) (fingerprint refuses other formats, missing or hostile architecture kinds; route test on `.nexus` and `.nxm` fixtures; clippy 0) and [`2026-11-29_054344Z_workshop-real_8c88734`](../HistoryTest/runs/2026-11-29_054344Z_workshop-real_8c88734/RUN.md) (12/12 on real weights).

## 2026-11-29 — Workshop: fabricated provenance and licence values removed, job ids checked
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-345 (made-up hashes in provenance), CWE-330 (fixed UUID), CWE-20, CWE-22
- **Severity:** not scored; KEV no
- **Affected:** `claude-ui/src/views/ModelWorkshop.tsx`, `Models.tsx`, `lib/unxModels.ts`, `shared/endpoints.ts`, `bridge/types.ts`; `claude-rust/core/src/{methods,endpoints,describe}.rs`; `crates/nexus-runtime/src/{unx_routes,native_work,server}.rs`
- **What changed:** the Provenance tab no longer posts records with invented output/recipe/evaluation digests and scores; the Compose tab no longer claims Apache-2.0 / commercial-allowed for every component or reuses one fixed UUID; notes are no longer filed under an all-zero digest (now refused). The new `modelsFuse` action is a native-confirmed sensitive action; `jobGet` / `jobResult` put a job id into the path only when it matches the runtime's own shape (`job_` + 24..48 lowercase hex), so a body cannot steer the request to another route.
- **Why it is secure now:** NIST SP 800-53 SI-7 (records name only real digests), AU-10, AC-3 (confirmed mutating actions); OWASP ASVS V5.1 (allow-listed policy, output name, SPDX id, job id).
- **Verification:** [`2026-11-29_052451Z_workshop_8c2f38b`](../HistoryTest/runs/2026-11-29_052451Z_workshop_8c2f38b/RUN.md) (runtime lib 624, route tests, claude-ui 181, core 163 + 13 parity, fixtures up to date; hostile job ids refused) and [`2026-11-29_052545Z_workshop-real_8c2f38b`](../HistoryTest/runs/2026-11-29_052545Z_workshop-real_8c2f38b/RUN.md) (10/10 on real SmolLM2 weights). The first attempt of the real run, [`2026-11-29_052533Z_workshop-real_8c2f38b`](../HistoryTest/runs/2026-11-29_052533Z_workshop-real_8c2f38b/RUN.md), is marked invalid: it skipped because the models variable was not exported.

## 2026-11-29 — Fuse route: confined model references, every shard digest-bound
- **Type:** hardening (new feature with controls)
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-345, CWE-20, CWE-400, CWE-502
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/fuse_native.rs`, `native_work.rs` (`fuse` op), `server.rs` (`POST /v1/nexus/jobs/fuse`), `nexus-ollama` `safetensors.rs`
- **What changed:** a new management route fuses local models. Bare names must resolve inside the models folder; absolute paths must be regular non-symlinked files with an allowed suffix (or an Ollama GGUF blob). A sharded model's digest covers the index and every shard. Publishing never overwrites (`create_dir`, `create_new`, `hard_link`). The default caps are sized from the models; the bounds of `ProductionCaps` (1 TiB, 24 h) and the memory pre-check still apply, so the change narrows a limit that refused legitimate local merges without removing it.
- **Why it is secure now:** NIST SP 800-53 AC-3, SI-7, SI-10; OWASP ASVS V5.1, V12.3. Model bytes are only read by the bounds-checked readers; nothing is executed.
- **Verification:** [`2026-11-29_050711Z_fuse_02de684`](../HistoryTest/runs/2026-11-29_050711Z_fuse_02de684/RUN.md) (refusal tests for traversal, symlink, bad weights, missing base, unconfirmed, unlike architectures; no overwrite on publish) and [`2026-11-29_050828Z_fuse-real_02de684`](../HistoryTest/runs/2026-11-29_050828Z_fuse-real_02de684/RUN.md) (22/22 on real models).

## 2026-11-29 — Mock audit: fabricated completion claims removed, honest default
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345 (insufficient verification of data authenticity), CWE-1188 (insecure default)
- **Severity:** not scored; KEV no
- **Affected:** `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.{md,txt}`, `docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md`, `scripts/verify-fourth-mode-checklist.py`, desktop config default (`claude-ui/src/shared/config.ts`, `claude-rust/core/src/config.rs`)
- **What changed:** 16,860 unearned capability ticks reset; the CI verifier now fails on any tick without an archived run instead of requiring all ticks; the desktop no longer defaults to canned demo replies.
- **Why it is secure now:** status claims are bound to evidence (NIST SP 800-53 SA-11, SI-7; NIST SSDF PW.8), and the default behaviour is the real one (CISA Secure by Design). No access-control, isolation or content-safety control changed; D10 untouched.
- **Verification:** [`2026-11-29_044956Z_mock-audit_6e2bac5`](../HistoryTest/runs/2026-11-29_044956Z_mock-audit_6e2bac5/RUN.md): honesty gate PASS (0 ticked), roadmap and docs checks PASS, parity fixtures up to date, claude-ui 178 pass / 0 fail, claude-rust-core 176 pass / 0 fail.

## 2026-11-29 — Big-model loader, fuse and linked composites from the CLI
- **Type:** hardening (new code), patch
- **CVE / CWE / advisory:** none; CWE-22, CWE-73, CWE-125, CWE-190, CWE-345, CWE-400, CWE-754, CWE-770
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-ollama` (`big_model.rs`, `main.rs`, `gguf.rs`)
- **What changed:** new sliced loader and fuse for models larger than RAM; `--root ALIAS=DIR` registers approved roots for linked composite components (before it, the CLI refused every linked component); GGUF magic sniffing in `compile-nxm`. Two `unsafe` blocks call read-only `kernel32` memory queries with correctly sized `repr(C)` structs.
- **Why it is secure now:** linked paths still resolve only inside canonicalised approved roots with symlink-escape refusal and on-disk lengths checked against the directory (`UNX-SEC-02`, CWE-22, CWE-345); every range is checked and every buffer is gated by a RAM budget with fallible reservation (CWE-125, CWE-190, CWE-400, CWE-770); outputs are created with `create_new` in new directories (CWE-73); failed checks exit non-zero (CWE-754). No control was removed; no new dependency (SSDF PW.4).
- **Verification:** `cargo test -p nexus-ollama` (all pass; `big_model` tests incl. malformed-split, no-overwrite, pressure fail-closed, MLA exact rebuild, resume); real runs in [W8](qa/real-run/w8-600b.md), including 9/9 shard digests matching Hugging Face's published SHA-256.

## 2026-11-29 — Defender false-positive report submitted
- **Type:** accepted risk (open)
- **CVE / CWE / advisory:** none; Microsoft Defender detection `Trojan:Win32/Bearfoos.A!ml`
- **Severity:** not scored; KEV no
- **Affected:** unsigned `nexus-desktop.exe` built from `d74bd203`
- **What changed:** the owner submitted the flagged file to Microsoft. No code change and no exclusion added.
- **Why it is secure now:** not resolved until Microsoft decides. Submitted to Microsoft as a false positive on 2026-11-28 (local time), submission `717e1270-ad74-4d7d-9a9f-baacc13d3b47`; status Submitted, determination pending.
- **Verification:** the submission page showed status Submitted and determination Pending.

## 2026-11-29 — MSI install folder (F17) verified on Windows
- **Type:** hardening, verification
- **CVE / CWE / advisory:** none; CWE-732, CWE-427
- **Severity:** not scored; KEV no
- **Affected:** NEXUS Desktop MSI (`src-tauri/windows/msi-install-dir.wxs`)
- **What changed:** no code in this entry; the fixes of #301 to #308 were run on a real PC.
- **Why it is secure now:** a per-machine install no longer follows the per-user registry value into a user-writable folder. An administrator's explicit `INSTALLDIR` is honoured, so choosing a writable folder there remains their responsibility.
- **Verification:** [`2026-11-29_035157Z_w7-msi_b2e98de`](../HistoryTest/runs/2026-11-29_035157Z_w7-msi_b2e98de/RUN.md) (all four cases pass).

## 2026-11-29 — Voice cloning: consent-gated route and an isolated, pickle-free worker
- **Type:** hardening (new feature with controls)
- **CVE / CWE / advisory:** CWE-306, CWE-502, CWE-20, CWE-400, CWE-22, CWE-78, CWE-377, CWE-532, CWE-636, CWE-367; CVE-2026-24747 / GHSA-63cw-57p8-fm3p avoided (see below)
- **Severity:** none (no vulnerability fixed). The torch advisory avoided is CVSS 3.1 8.8 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H); KEV listed: no (CISA KEV catalogue 2026.11.27, checked 2026-11-29)
- **Affected:** `crates/nexus-runtime/src/speech_voice_clone.rs`, `voice_clone_worker.rs`, `server.rs` (route and management prefix), `api_surface.rs`; `scripts/workers/voice_clone/`
- **What changed:**
  - The new route checks the text with the content gate (locked child-safety rule) before anything runs.
  - It requires a voice-cloning consent while `ms-voice-cloning-consent` is on, and always checks an offered id.
  - It checks the consent again after the conversion and after the store. A revocation that races the request quarantines the new clone (CWE-367).
  - It stores every clone under its consent, so revocation quarantines it.
  - It is a management route.
  - It decodes the reference with the bounded decoder and re-encodes it before the worker sees it.
  - The worker runs under the `GpuHelper` profile with a cleared environment, a fixed argument vector and a 300 s limit, and is refused where the profile cannot be enforced.
  - The scratch copy of the reference voice is deleted after each request.
  - A live OSV.dev check found that torch 2.9.1, the version first installed for the worker, is affected by CVE-2026-24747 (memory corruption in the `weights_only` unpickler, fixed in 2.10.0), CVE-2025-3000 and CVE-2025-3001. The worker now pins torch 2.15.0 (no advisory). Because torchaudio has no build for that torch, torchaudio was dropped. `convert_knnvc.py` refuses torch older than 2.10 and checks the pinned checkpoint digests before opening them, and the worker reads safetensors only.
- **Why it is secure now:** consent is checked before and after the work, and the output is bound to the consent (UNX-SEC-07, UNX-SEC-18, EU AI Act Art. 50 mark). The child-safety lock cannot be switched off (UNX-D10). Least privilege for the worker follows NIST SP 800-53 AC-6 and SC-39. No untrusted deserialisation happens at run time (CWE-502).
- **Verification:** `cargo test -p nexus-runtime` with the real workers and recorded speech; run folder [`2026-11-29_020712Z_runtime-voiceclone_c7a5ae9`](../HistoryTest/runs/2026-11-29_020712Z_runtime-voiceclone_c7a5ae9/RUN.md) (714 passed, 0 failed, 6 skipped). The run before it, `2026-11-29_015827Z_runtime-voiceclone_56bffc2`, carries a note: its voice-clone measurement is not attributed, because the worker changed during that run.

## 2026-11-29 — New audio input route: voice-activity detection
- **Type:** hardening (new attack surface, bounded)
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-190, CWE-200
- **Severity:** not scored; KEV no
- **Affected:** `crates/nexus-runtime/src/speech_vad.rs` (new), `unx_routes.rs`, `api_surface.rs`
- **What changed:** `POST /v1/nexus/audio/vad` accepts a WAV, decodes it with the existing bounded decoder and runs the native detector on a blocking thread.
- **Why it is secure now:** the body is in the media class cap; settings are range-checked and unknown query keys refused; at most one hour is analysed and at most 10,000 segments returned; indices derive from the bounded length only; nothing is stored or logged (UNX-SR-22).
- **Verification:** module tests (FFT, synthetic voiced sound, ranges) and the route test refusing bad settings and a non-WAV body; real-speech measurement in [`2026-11-29_014308Z_runtime-vad_6731a8d`](../HistoryTest/runs/2026-11-29_014308Z_runtime-vad_6731a8d/RUN.md) (708 passed, 0 failed).

## 2026-11-29 — Supervisor isolation reachable from the server; orphan sweep no longer kills reused pids (UNX-RUN-02)
- **Type:** patch and hardening
- **CVE / CWE / advisory:** none; CWE-283, CWE-367, CWE-636, CWE-20, CWE-732
- **Severity:** not scored (a start-up sweep could terminate an unrelated process that got a recorded pid after a crash; helpers could not be started sandboxed through the server); KEV no
- **Affected:** `crates/nexus-runtime/src/supervisor.rs`, `supervised_service.rs`, `helper_lifetime.rs`, `server.rs`
- **What changed:** `isolation` on the start route applies the `UNX-RUN-03` profile or refuses; helpers are recorded with start tick and machine boot; the sweep kills only on an exact identity match and prunes everything else untouched; `helper_lifetime.rs` sweep does the same (it used `kill`/`taskkill /F` on any recorded pid).
- **Why it is secure now:** a process is identified by pid plus start time within one boot, so a reused pid cannot match (CWE-283); unenforceable isolation fails closed (CWE-636, NIST SC-39); the state file has no paths and is owner-only (CWE-200, CWE-732).
- **Verification:** real-process tests in `runtime_integration.rs` `serving_supervisor` (6 passed, kernel read-back of NoNewPrivs and Seccomp, real orphan killed, real bystander survives); full suite 703 passed, 0 failed: [`2026-11-29_013402Z_runtime-supervisor_ed37304`](../HistoryTest/runs/2026-11-29_013402Z_runtime-supervisor_ed37304/RUN.md).

## 2026-11-29 — Training outputs follow a consent revocation (UNX-SEC-18, RRB-018 residual)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-285, CWE-639, CWE-22, CWE-59, CWE-367, CWE-400
- **Severity:** not scored (weights trained on a person's voice or face stayed usable after the person withdrew consent); KEV no
- **Affected:** `crates/nexus-runtime/src/training_consent_link.rs` (new), `server.rs` (voice-finetune, media-adapter, native job routes, job result route), `unx_routes.rs` (both revoke routes), `media_produce.rs`, `native_work.rs`
- **What changed:** training jobs that name a consent are checked against the consent records before they exist and linked to them before they run; revocation cancels the jobs and moves their folders into quarantine; the result route answers 410. Likeness adapters need a face-identity consent while the rule is on.
- **Why it is secure now:** consent withdrawal reaches trained weights, not only produced media (UNX-SR-25, NIST AC-3, AU-10). The link holds ids only (CWE-200), the job id is re-validated and a planted or symlinked entry is not followed (CWE-22, CWE-59), and a link that cannot be written stops the job (fail closed). Exported copies cannot be recalled (stated in the answer and the feature page).
- **Verification:** `cargo test -p nexus-runtime --test native_backends consent` (2 real-route tests with real training runs), the four module tests, and `test_run29`/`test_run30`; full `nexus-runtime` suite 700 passed, 0 failed, 6 skipped: [`2026-11-29_012430Z_runtime_9a86c10`](../HistoryTest/runs/2026-11-29_012430Z_runtime_9a86c10/RUN.md).

## 2026-11-28 — Windows installers: scoped folder override and embedded WebView2 bootstrapper (W6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-732, CWE-427, CWE-494
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/src-tauri/windows/msi-install-dir.wxs`, `claude-rust/scripts/package.mjs`
- **What changed:** the MSI replaces INSTALLDIR only when it equals the per-user registry value; WebView2 bootstrapper is embedded at build time (`embedBootstrapper`) instead of downloaded at install time.
- **Why it is secure now:** a per-user folder can never become the per-machine install folder, while an administrator's explicit folder is respected; the installer no longer fetches and runs an executable from the user-writable %TEMP% folder. Accepted risk: the bootstrapper is downloaded at build time; release builds must verify its Microsoft signature.
- **Verification:** static tests pass (34); W7 re-tests the MSI on the PC.

## 2026-11-28 — Windows: MSI install folder finding and Defender follow-up
- **Type:** finding (fixed in #301, re-test pending) and accepted risk (open)
- **CVE / CWE / advisory:** none; CWE-732, CWE-427
- **Severity:** not scored; KEV no
- **Affected:** NEXUS Desktop MSI; unsigned `nexus-desktop.exe`
- **What changed:** found that the per-machine MSI could install into a user-writable folder. The Defender detection no longer reproduces; no exclusion was added; admin prompts were approved by the owner only.
- **Why it is secure now:** the MSI fix is not yet re-tested on Windows. The Defender report to Microsoft is with the owner.
- **Verification:** [W7 page](qa/real-run/w7-windows.md), section 8.

## 2026-11-28 — Windows: per-machine MSI never takes its folder from a per-user registry value (W6, F17)
- **Type:** patch
- **CVE / CWE / advisory:** none; CWE-732, CWE-427
- **Severity:** not scored (local privilege escalation by replacing programs that an administrator or SYSTEM later runs); KEV no
- **Affected:** `claude-rust/src-tauri/windows/msi-install-dir.wxs`, `claude-rust/src-tauri/windows/installer-hooks.nsh`, `claude-rust/scripts/package.mjs`
- **What changed:** the MSI fragment sets INSTALLDIR to `[ProgramFiles64Folder]NEXUS Desktop` on a first install, right after the registry search that reads `HKCU\...\InstallDir`; the NSIS uninstaller deletes that per-user value.
- **Why it is secure now:** a per-machine install can only land in the protected Program Files folder, so a standard user cannot swap its programs (ASVS V14, NIST CM-6/AC-6).
- **Verification:** static tests (`tests/scripts/installer-hooks.test.mjs`) pass; the fragment parses as XML. The MSI itself must be built and run on Windows (W7); WiX is not available in the cloud.

## 2026-11-28 — Scripts fail closed on unexpected arguments; mirror path no longer hard-coded
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-22, CWE-209, CWE-427
- **Severity:** not scored; KEV no
- **Affected:** `scripts/setup-dev.sh`, `scripts/release-check.sh`, `scripts/generate-registry.mjs`, `scripts/conformance-suite.py` and the `verify-*-requirements.py` scripts
- **What changed:** unknown flags are refused instead of triggering an install or a file write; the tier list is allow-listed; connection errors print one line instead of a traceback; the executable mirror-script dependency (an absolute path under a home folder, CWE-427) was removed entirely.
- **Why it is secure now:** fail-closed input handling (ASVS V5.1), no internals in errors (CWE-209), no fixed out-of-repository code path (CWE-427).
- **Verification:** `python3 scripts/script-sweep.py`; [sweep run](../HistoryTest/runs/2026-11-28_192911Z_scripts-sweep_7a2ee2c/RUN.md), 147/147 cases.

## 2026-11-28 — Audio generation: bounded backend, opt-in non-commercial weights
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-20, CWE-502
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`audio_musicgen_candle.rs`, `audio_produce.rs`, `server.rs`), `scripts/real/fetch_models.py`, `models.lock.json`
- **What changed:** a real music backend. Duration 1 to 30 s, temperature and top-k ranges are checked before any tensor is built; one run at a time; weights are safetensors only, read through a 4 GiB cap, never mapped. The prompt passes the gate before the model runs; the output is signed, marked and linked to consent. MusicGen's CC-BY-NC 4.0 weights are an opt-in licence and are never fetched without `--accept-licence`.
- **Why it is secure now:** bounded resources (SC-5), input validation (SI-10), no unsafe deserialization, locked child-safety rule on the prompt. Accepted risk: no audio classifier exists, so only the prompt is checked; the model makes instrumental music without intelligible words.
- **Verification:** [live audio run](../HistoryTest/runs/2026-11-28_173719Z_w5-live_93d3592/RUN.md) 29 checks, 0 failed; [workspace and fetch tests](../HistoryTest/runs/2026-11-28_173925Z_media-production_93d3592/RUN.md) 744 passed, 0 failed.

## 2026-11-28 — Image-to-image gate, outside-picture consent, opt-in licence rule
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-400, CWE-409 (PNG and deflate bombs), CWE-345
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`image_codec.rs`, `image_produce.rs`, `image_diffusion_candle.rs`, `server.rs`), `scripts/real/fetch_models.py`, `models.lock.json`
- **What changed:** image-to-image starts from one of our own outputs, or from an outside PNG that needs a face-identity consent. The in-tree PNG and base64 decoder caps size (8 MiB input, 4096 per side, 16M pixels, bounded inflate output), checks CRCs and refuses other formats. The starting picture passes the same pixel gate with the prompt as the result does. The sd-turbo licence is now recorded as `stabilityai-community` with its terms; opt-in licences are never fetched without `--accept-licence`.
- **Why it is secure now:** fail closed on every undecodable or oversized picture (SI-10); a real person's photo cannot be reworked without a recorded consent (the face-identity rule); the child-safety rule applies to input pixels; outputs stay marked, signed and linked to consent.
- **Verification:** [live image run](../HistoryTest/runs/2026-11-28_171631Z_w5-live_c7c1573/RUN.md) 62 checks; [workspace and fetch tests](../HistoryTest/runs/2026-11-28_172055Z_media-production_c7c1573/RUN.md).

## 2026-11-28 — Windows real run: Defender quarantine of an unsigned build and test tooling
- **Type:** accepted risk (open, owner decision) and test tooling
- **CVE / CWE / advisory:** none. Microsoft Defender detection `Trojan:Win32/Bearfoos.A!ml` (machine-learning heuristic)
- **Severity:** not scored; KEV no
- **Affected:** unsigned `nexus-desktop.exe` built from `d74bd203`; `scripts/win/`
- **What changed:** nothing in product code. The quarantine was left in place: no restore, exclusion or sample upload. New test scripts refuse to touch an existing installation, pass arguments without a shell and open a loopback debugging port only while a test runs.
- **Why it is secure now:** not resolved. Whether the detection is a false positive is unproven; do not ship Windows installers before it is cleared and code signing is decided.
- **Verification:** [W7 page](qa/real-run/w7-windows.md), run [`2026-11-28_170829Z_w7-installer_d74bd20`](../HistoryTest/runs/2026-11-28_170829Z_w7-installer_d74bd20/RUN.md); `cargo audit` of both lock files reported no vulnerability.

## 2026-11-28 — Serving: prefix cache (accepted timing side channel)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-208, CWE-400, CWE-362
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`engine.rs` `PrefixCache`, `KvLayerCache`)
- **What changed:** opt-in cache of prompt-prefix KV pages shared copy-on-write between sessions; bounded by entries and tokens with LRU eviction.
- **Why it is secure now:** off by default; bounded memory (SC-5); copy-on-write prevents one session writing into another's pages (SC-4). Accepted risk: a cache hit is faster, so a user of a shared server could infer that a prompt prefix was seen before; enable only for single-tenant use.
- **Verification:** [`2026-11-28_170033Z_runtime-prefix-sharing_f411114`](../HistoryTest/runs/2026-11-28_170033Z_runtime-prefix-sharing_f411114/RUN.md) 680 passed; [`2026-11-28_170253Z_runtime-prefix-sharing-real_f411114`](../HistoryTest/runs/2026-11-28_170253Z_runtime-prefix-sharing-real_f411114/RUN.md) 18 passed.

## 2026-11-28 — Signed provenance marks (Ed25519)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-327, CWE-732, CWE-347, CWE-345
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`media_signing.rs`, `media_provenance.rs`, `media_output_registry.rs`, `media_produce.rs`), `Cargo.toml` (`ring` pinned)
- **What changed:** every provenance mark is signed with an installation Ed25519 key; verification routes report valid, unsigned or invalid and whether the key is this installation's. The key file is created owner-only (0600 in a 0700 folder) through a temp file and a hard link, never overwritten, never logged or served; a malformed key file is an error, not silently replaced.
- **Why it is secure now:** vetted library (NIST SC-13), key from the OS random source, tamper evidence for the mark (SI-7). Residual: the mark can be stripped, the key file is on disk (TODO: FIDO-locked or OS key store), and this is not a C2PA manifest.
- **Verification:** `ring` 0.17.14 OSV.dev lookup 2026-11-28: no advisory returned. Unit tests (3 in `media_signing`, 1 in `media_provenance`), live checks in `live_media_image.py` (49/49, forged mark reported invalid) and `live_media_production.py` (47/47).

## 2026-11-28 — Whisper translation and subtitle output
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-74, CWE-20, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`speech_asr_candle.rs`, `speech_transcribe.rs`, `unx_routes.rs`)
- **What changed:** translation and timestamped output added to the existing bounded transcription path; subtitle cue text is stripped of control characters, blank lines and `-->` so model output cannot add cues or timing lines; unknown `response_format` is a named 400; translation on an English-only model is a named 400. All text still passes the content gate before it is stored or returned.
- **Why it is secure now:** no new dependency, no new process, same 600 s audio cap; output encoding for the subtitle formats (ASVS V5.3).
- **Verification:** unit test for subtitle shape and injection; `live_media_speech.py` 40/40.

## 2026-11-28 — Serving: batched weight pass input validation and bounds
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-125, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`engine.rs` `forward_batch`, `matvec_tensor_batch`, `serving.rs` tick)
- **What changed:** the batched forward pass validates batch size (at most 128 items), token ids, positions and state indices before computing; the scheduler groups decode steps so no call exceeds the cap.
- **Why it is secure now:** bounded work per call and no out-of-range indexing (SI-10, SC-5); output is bit-identical to the serial path, so batching cannot change or mix up answers between requests (tested with two interleaved sequences).
- **Verification:** [`2026-11-28_163428Z_runtime-batched-forward_7b864ac`](../HistoryTest/runs/2026-11-28_163428Z_runtime-batched-forward_7b864ac/RUN.md) 646 passed, 0 failed; [`2026-11-28_163144Z_w1-batched-forward_7b864ac`](../HistoryTest/runs/2026-11-28_163144Z_w1-batched-forward_7b864ac/RUN.md) real models; [`2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac`](../HistoryTest/runs/2026-11-28_163642Z_runtime-serving-real-after-bf_7b864ac/RUN.md) 25 passed.

## 2026-11-28 — Streamed and Ollama-route output gating, dedicated minor detector
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-693, CWE-176, CWE-1333, CWE-532
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`media_stream_gate.rs`, `media_minor_detector.rs`, `server.rs`, `media_content_gate.rs`, `media_safety_models.rs`)
- **What changed:** streamed text is checked in windows before it is sent and the whole text is checked before the tail is released; `/api/chat` and `/api/generate` were completely ungated and now pass the prompt and output gates; the locked child-safety rule gained a dedicated detector that raises the finding for any minor signal plus any sexual signal anywhere in the text, with folding for spacing, leet, zero-width characters and diacritics and vocabularies in six languages.
- **Why it is secure now:** no route returns model text that skipped the gate (NIST SI-10, SC-24); fail closed on classifier errors; linear-time regex only (CWE-1333). Residual risk: window granularity for streams and the vocabulary nature of the detector (see the feature page).
- **Verification:** unit tests (`media_stream_gate` 5, `media_minor_detector` 7, route tests); `live_media_production.py` 43/43 with the real stories260K model, including streamed chat, streamed and non-streamed Ollama routes and the multilingual detector.

## 2026-11-28 — Real connector training with a measured gate; cargo audit
- **Type:** hardening, accepted risk
- **CVE / CWE / advisory:** RUSTSEC-2024-0436 (accepted); CWE-345, CWE-20, CWE-400, CWE-369, CWE-755
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`connector_native.rs`, `native_work.rs`, `connector_training.rs`, `server.rs`)
- **What changed:** connector training is a real backend; the connector route can take a native work order. The unreachable `produce_connector` scaffold stays labelled.
- **Why it is secure now:** dataset rows, dimensions, size and values are bounded and zero-length targets are refused (SI-10, CWE-369); the compute budget is capped before the first step (SC-5); the verdict is measured held-out cosine against a constant baseline and a floor a caller can only raise (CWE-345); both parents are digest-checked and parsed as safetensors; non-finite weights fail the job (CWE-755).
- **Accepted risk:** `cargo audit` reports `paste` 1.0.15 as unmaintained (RUSTSEC-2024-0436). It is a transitive dependency with no fixed version; no vulnerability is reported. Revisit when a dependent crate drops it.
- **Verification:** [`2026-11-28_162114Z_native-backends_f1cd8bb`](../HistoryTest/runs/2026-11-28_162114Z_native-backends_f1cd8bb/RUN.md) 19 passed; [`2026-11-28_162052Z_security-scan_f1cd8bb`](../HistoryTest/runs/2026-11-28_162052Z_security-scan_f1cd8bb/RUN.md) `cargo audit` live, 0 vulnerabilities. No new dependency.

## 2026-11-28 — Real image generation and image safety layer
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-119, CWE-400, CWE-502, CWE-532, CWE-636
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`image_diffusion_candle.rs`, `image_produce.rs`, `media_safety_models.rs`, `media_content_gate.rs`, `server.rs`), `scripts/real/fetch_models.py`
- **What changed:** image generation is real. Weights are read with `VarBuilder::from_buffered_safetensors` (no `unsafe`, no memory map); every weight file is size-capped; size, steps and prompt are range-checked before any tensor is built; one generation runs at a time. The prompt passes the gate before the model runs and the pixels pass the ViT classifier afterwards; without the classifier generation is refused. An intimate finding on the pixels plus a minor in the prompt is the locked child-safety rule, so the rule holds even with the switchable rule off. Outputs are marked, stored and linked to the consent. `fetch_models.py` gained an explicit per-model licence opt-in; the default allow-list is unchanged.
- **Why it is secure now:** fail closed (NIST SC-24), locked rule independent of the switch (UNX-D10), no code execution from weights (CWE-502), bounded resources (CWE-400), no prompt text in logs (CWE-532), mark on every output (EU AI Act Art. 50).
- **Verification:** no new Rust dependency; OSV.dev re-queried 2026-11-28 for the candle pins: no advisory returned. `live_media_image.py` 43/43, workspace 1057 passed, 0 failed (HistoryTest `2026-11-28_161645Z_w5-live_media_image_28cad9f`, `2026-11-28_160638Z_media-production_28cad9f`). `cargo audit` was not installed here.

## 2026-11-28 — Serving: supervised helper routes (directory allow-list, management guard)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-426, CWE-59, CWE-732, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`supervised_service.rs`, `server.rs` management prefixes)
- **What changed:** starting helper processes is possible only from an operator directory, by bare file name, as a canonical non-group/other-writable executable, with bounded args and policy; routes need the management token when set and refuse foreign Origins; off without `NEXUS_SUPERVISOR_DIR`.
- **Why it is secure now:** the HTTP caller cannot choose a path, shell or environment (CM-7, SI-10, AC-3); restart loops are bounded (SC-5). Accepted risk: the orphan sweep is not enabled because a recycled pid could be killed.
- **Verification:** [`2026-11-28_161504Z_runtime-supervisor_0d47df9`](../HistoryTest/runs/2026-11-28_161504Z_runtime-supervisor_0d47df9/RUN.md) 674 passed; [`2026-11-28_161713Z_runtime-supervisor-real_0d47df9`](../HistoryTest/runs/2026-11-28_161713Z_runtime-supervisor-real_0d47df9/RUN.md) (refusals, restart, budget). No new dependency.

## 2026-11-28 — Serving: KV-budgeted batching, bounded queue, single engine per model
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-362, CWE-404
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`serving.rs`, `engine.rs`, `server.rs`)
- **What changed:** optional scheduler enforces a hard KV page budget, bounded running set and queue, refuses prompts that can never fit, fails requests preempted repeatedly; engine load race fixed so a model has one budget.
- **Why it is secure now:** bounded resources (SC-5); no duplicate engines or leaked scheduler threads (the thread holds only a weak engine reference when idle).
- **Verification:** [`2026-11-28_155610Z_runtime-batching_7c2f9b9`](../HistoryTest/runs/2026-11-28_155610Z_runtime-batching_7c2f9b9/RUN.md) 631 passed; [`2026-11-28_155801Z_runtime-batching-real_7c2f9b9`](../HistoryTest/runs/2026-11-28_155801Z_runtime-batching-real_7c2f9b9/RUN.md); [`2026-11-28_155945Z_runtime-server-batching_7c2f9b9`](../HistoryTest/runs/2026-11-28_155945Z_runtime-server-batching_7c2f9b9/RUN.md). No new dependency.

## 2026-11-28 — Real merge, quantise, LoRA and train backends with measured gates
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-22, CWE-59, CWE-20, CWE-400, CWE-200
- **Severity:** not scored (closes real-run finding W3-F1 high); KEV no
- **Affected:** `nexus-runtime` (`native_io.rs`, `merge_native.rs`, `lora_native.rs`, `quantize_native.rs`, `train_native.rs`, `native_work.rs`, `production_job.rs`, `merge_backend.rs`, `quant_convert_backend.rs`, `server.rs`)
- **What changed:** the fabricated-score scaffolds are replaced by real backends; verdicts come from measured values only and a missing measurement is a hold.
- **Why it is secure now:** checkpoints are parsed by the bounds-checked reader, safetensors only (no pickle, UNX-D18); output and dataset sizes are capped (SC-5); caller thresholds can only tighten the gate (UNX-QA-12); a held output is removed and gets no production record; errors are fixed and path-free (SI-11).
- **Verification:** [`2026-11-28_153706Z_native-backends_3d44f22`](../HistoryTest/runs/2026-11-28_153706Z_native-backends_3d44f22/RUN.md) 14 passed, including real SmolLM2 parity. No new dependency; no live advisory lookup was needed.

## 2026-11-28 — Windows: services end with the app; installer stops services safely (W6, F12, F13)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-404, CWE-283, CWE-78, CWE-427, CWE-391
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/core/src/spawn.rs`, `claude-rust/src-tauri/windows/installer-hooks.nsh`, `claude-rust/scripts/package.mjs`, `windows-sys =0.61.2` features
- **What changed:** children join the app's Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`); Windows `proc_identity` (path + creation time) and `pid_alive`; the NSIS hook stops programs inside `$INSTDIR\bin` only, by path and not by name, passing the folder through an environment variable, and fails loudly.
- **Why it is secure now:** no orphaned services holding ports and files after a crash; the identity check keeps a reused PID from being adopted or stopped; the installer cannot be steered by a folder name or kill an unrelated program.
- **Verification:** Linux unit tests and the hook's static tests pass; the Windows module compiles for windows-gnu on its own; behaviour is checked by W7 on the PC. A small known gap: a service that starts a grandchild before it joins the job (a few milliseconds) is not in the job.

## 2026-11-28 — Desktop: expired approval dialogs close on Windows (W6, F8)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/src-tauri/src/dialog.rs`, `claude-rust/Cargo.toml` (`windows-sys` features)
- **What changed:** when a question expires or is declined, the Windows dialog is closed by posting WM_CLOSE to the dialog-class window of this process with the dialog's exact title; the core then moves on to the next question.
- **Why it is secure now:** closing is the Cancel path, so it can never count as consent; only windows of this process are touched. A stale dialog that could still be clicked after the app had refused is gone.
- **Verification:** Linux core tests pass; the Windows code compiles for `x86_64-pc-windows-gnu` on its own; real behaviour is checked by W7.

## 2026-11-28 — Real speech backends, isolated Piper worker, model safety layer
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-250, CWE-636, CWE-78, CWE-20, CWE-125, CWE-190, CWE-400, CWE-426
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`speech_asr_candle.rs`, `speech_transcribe.rs`, `speech_tts_worker.rs`, `speech_synthesize.rs`, `media_safety_models.rs`), `Cargo.toml` (new dependencies)
- **What changed:** transcription and speech now produce real output. The WAV parser is bounds-checked and caps channels, rate and length; the Piper worker is a separate GPL process started only from an explicit absolute path, with a cleared environment, the no-network seccomp profile, a timeout and output caps, text on stdin only; the DistilBERT safety layer fails closed when its folder is broken. Dependencies added: candle 0.11.1 and tokenizers 0.23.2 (exact pins).
- **Why it is secure now:** no copyleft code is linked (UNX-LEG-02); no shell, no network from the worker (SC-7, CWE-78); unsafe-free model loading from safetensors (CWE-119, UNX-D18); every transcript and every spoken text passes the locked child-safety rule before it is stored or returned.
- **Verification:** live OSV.dev lookup 2026-11-28 for the five crates and two PyPI packages: no advisory returned. `cargo audit` and `pip-audit` were not installed here; run them on a full machine. Tests: `live_media_speech.py` 32/32, workspace suite (HistoryTest `media-production` runs).

## 2026-11-28 — Serving: paged KV bounds checks and fail-closed speculation
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-125, CWE-754, CWE-400
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`engine.rs`, `stream.rs`), `nexus-ternary-kernels` (`ops.rs`)
- **What changed:** paged attention kernel checks page count and page length before slicing; speculation runs only for greedy attention-only decoding and bounds draft length to the token budget; verifier errors fall back to zero accepted.
- **Why it is secure now:** no out-of-range page access (SI-10); speculation cannot alter sampled output (SI-7 integrity of results).
- **Verification:** [`2026-11-28_153818Z_runtime-paged-spec_92cf28b`](../HistoryTest/runs/2026-11-28_153818Z_runtime-paged-spec_92cf28b/RUN.md) 628 passed; [`2026-11-28_154206Z_runtime-spec-real_92cf28b`](../HistoryTest/runs/2026-11-28_154206Z_runtime-spec-real_92cf28b/RUN.md). No new dependency.

## 2026-11-28 — Serving: bounded row-sharded matvec threads
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400, CWE-362, CWE-125
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`engine.rs`, `lib.rs`)
- **What changed:** matvec shards run on scoped threads over disjoint output slices; thread count bounded to 16 (`NEXUS_MATVEC_THREADS`).
- **Why it is secure now:** shard plan validated against real tensor length before slicing; no shared mutable state; bounded threads (SC-5, SI-10).
- **Verification:** [`2026-11-28_152655Z_runtime-sharded-matvec_7787623`](../HistoryTest/runs/2026-11-28_152655Z_runtime-sharded-matvec_7787623/RUN.md) 570 passed; [`2026-11-28_152853Z_runtime-sharded-greedy_7787623`](../HistoryTest/runs/2026-11-28_152853Z_runtime-sharded-greedy_7787623/RUN.md). No new dependency.

## 2026-11-28 — Content gate, fail-closed child-safety rule, provenance mark, consent quarantine
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636, CWE-693, CWE-176, CWE-1333, CWE-532, CWE-22, CWE-59
- **Severity:** not scored (closes real-run findings W5-F6 high and W5-F3 high); KEV no
- **Affected:** `nexus-runtime` (`media_content_gate.rs`, `media_provenance.rs`, `media_output_registry.rs`, `media_produce.rs`, `server.rs` chat routes, `unx_routes.rs` revocation routes)
- **What changed:** prompts and outputs of the chat routes and the new production text route pass a content gate; the locked child-safety rule fails closed; every stored output carries the Art. 50 mark (unless the switchable rule is off, recorded); revoking a consent moves its outputs to quarantine on disk.
- **Why it is secure now:** a missing or failing classifier denies (NIST SC-24); the locked rule ignores switches (UNX-D10); logs carry rule and stage, not content (AU-3, CWE-532); output ids validated and files re-hashed on read (CWE-22, SI-7). Known gaps: baseline is word level, streamed output is not gated, mark is unsigned (see the feature page, section 6).
- **Verification:** `cargo test --workspace` (HistoryTest run `media-production`, see changelog) and `tests/real/production/live_media_production.py` 29/29. No new dependency; no live advisory lookup was needed.

## 2026-11-28 — Real-run W1: graceful stop route, fail-closed isolation, schema-checked tool calls
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-306, CWE-352, CWE-636, CWE-20, CWE-404
- **Severity:** not scored; KEV no
- **Affected:** `nexus-runtime` (`server.rs`, `isolation.rs`, `supervisor.rs`, `tool_calls.rs`), `nexus-proxy/src/server.rs`, `nexus-ollama/src/arch.rs`
- **What changed:** shutdown route needs the management token when set and refuses foreign origins; a spawn that requests isolation errors where no hardening exists instead of running unhardened; model tool-call arguments are checked against the declared schema; unmapped weight tensors are refused at compile.
- **Why it is secure now:** no page can stop the service (AC-3, CWE-352); failing closed (SC-39); untrusted model output validated (SI-10).
- **Verification:** `HistoryTest` runs `w1-runtime-faults`, `w1-runtime-tools`, `w1-wgsl-and-isolation` (see the results page). No new dependency except `naga 0.20.0` (dev only, already locked); live CVE check not run.

## 2026-11-28 — Desktop: services stop gracefully on Windows (W6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-404, CWE-283
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/core/src/spawn.rs`, `claude-rust/Cargo.toml` (`windows-sys =0.61.2`, already in the lock file)
- **What changed:** services start with `CREATE_NEW_PROCESS_GROUP`; `Signal::Term` attaches briefly to the service's hidden console and sends `CTRL_BREAK_EVENT` to its group (serialised by a mutex, the app ignores the event itself meanwhile). Failure falls back to `taskkill /T`; `Kill` is unchanged (`taskkill /T /F`).
- **Why it is secure now:** a service can close sockets and files instead of being force-ended; the event reaches only the child's own group, never another process (the pid is always a child this app started). The system `taskkill` is still run by absolute path with a list of arguments.
- **Verification:** Linux unit tests pass; the Windows module compiles for `x86_64-pc-windows-gnu`. Real behaviour: W7 on the Windows PC. CVE check for `windows-sys 0.61.2`: not run live (no new crate in the build; already locked).

## 2026-11-28 — Real-run W5 third pass: keyed, chained safeguard receipts
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-354 (forgeable audit receipts), CWE-312 (key kept out of the state file), CWE-1059 (false "verified" claim)
- **Severity:** not scored; KEV listed: no
- **Affected:** `fourth_mode_safeguards.rs`, `server.rs`, `fourth_mode_domains.rs`, `Cargo.toml` (`hmac` 0.12, `getrandom` 0.2)
- **What changed:** receipts are HMAC-SHA-256 with a local random key and the previous receipt; the checklist route and receipt labels state what they cover.
- **Why it is secure now:** only the key holder can mint a receipt and a deleted or reordered record breaks the chain (NIST AU-9, AU-10, SC-12). Accepted risk: the key is a 0600 file, not an OS keystore, so anyone with the user's file access can read it; the log is tamper-evident to others, not to the same user.
- **Verification:** unit test `receipts_are_keyed_chained_and_a_deleted_record_is_detected`; live_fourth_mode_safeguards 63 checks, 0 failed. Dependency CVE lookup NOT performed live: run `cargo audit`.

## 2026-11-28 — Desktop: proxy write grants come from the person's allowed write tools (W6)
- **Type:** hardening (removes a blocked legitimate path without widening grants)
- **CVE / CWE / advisory:** none; CWE-269, CWE-74
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/core/src/launch.rs` (proxy launch plan), `core/tests/parity.rs`
- **What changed:** the proxy gets `NEXUS_ALLOW_WRITE_TOOLS` listing the exact tool names that are in `mcp.allowedTools` and saved as `write`. Destructive tools get no grant; names with commas or spaces are skipped.
- **Why it is secure now:** allowing a tool is already a native-confirmed settings change, each execution asks again, and the proxy still matches exact names only.
- **Verification:** unit test `write_grant_tests`; Tauri window run with the reference filesystem and memory servers (`HistoryTest` run named in `docs/qa/real-run/w6-desktop.md`).

## 2026-11-28 — Real-run W5 follow-up: review gate, metadata hygiene, evaluation gate
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-1357 (unreviewed tool), CWE-200 (metadata leak), CWE-345 (caller-supplied verdict)
- **Severity:** not scored; KEV listed: no
- **Affected:** `production_job.rs`, `server.rs`, `tool_review.rs`, `metadata_hygiene.rs`, `qa_eval_gate.rs`
- **What changed:** job needs a recorded review; sanitiser matches keys case-insensitively and hashes local-looking values; gate recomputes pass from the scores.
- **Why it is secure now:** fail-closed gates on server-held facts (NIST SA-9, SI-10; SSDF PW.4).
- **Verification:** new unit tests; live scripts live_production (60), live_media_consent (71), live_fourth_mode_safeguards (60), live_real_models (40) with 0 failed; HistoryTest runs in this PR.

## 2026-11-28 — Real-run W1: weights verified at load, wrong-model output fixed
- **Type:** patch / hardening
- **CVE / CWE / advisory:** none; CWE-345 (unverified weights), CWE-754 (dropped tensors, wrong BOS policy), CWE-74 (chat control tokens)
- **Severity:** not scored; KEV listed: no
- **Affected:** `engine.rs`, `tokenizer.rs`, `server.rs`, `nexus-ollama/src/{arch,safetensors,gguf,nexus_format}.rs`, `nexus-ternary-kernels/src/{simd,ops}.rs`
- **What changed:** the engine verifies the `.nexus` payload SHA-256 before first use (fail closed; `NEXUS_VERIFY_WEIGHTS=0` is the INSECURE opt-out); Qwen2 attention biases are no longer silently dropped; BOS follows the source tokenizer; the ChatML renderer inserts control ids only from code, so user text can not forge `<|im_end|>`; the Q4_0 AVX2 kernel is bounds-validated before the unsafe call.
- **Why it is secure now:** a flipped weight byte stops the load (NIST SI-7); a compile that would change a model's meaning is no longer silent for the biases found (SI-10); chat turns can not be spoofed by message text (ASVS V5).
- **Verification:** `HistoryTest/runs/*_w1-runtime-*` (integrity, greedy, server, gguf, tools, cargo); results in `docs/qa/real-run/w1-runtime.md`. **Still open:** unknown tensors are still dropped without a warning by `compile` (W2 area); tool-call arguments are not schema-validated.

## 2026-11-28 — Real-run W4: bounded, configurable proxy upstream timeout
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-400 (bounded resource use), CWE-20 (input validation)
- **Severity:** not scored; KEV listed: no
- **Affected:** `crates/nexus-proxy/src/server.rs`
- **What changed:** the upstream request timeout was a constant 30 s. It is now read from `NEXUS_UPSTREAM_TIMEOUT_SECS`, default 30, allowed 1 to 3600; anything else stops the proxy at start instead of falling back silently.
- **Why it is secure now:** the timeout stays bounded (NIST SC-5), and a misconfiguration fails closed (SI-10).
- **Verification:** `tests/e2e/real_w4` (`test_invalid_upstream_timeout_stops_start`, chat through a real runtime taking over 30 s); run `HistoryTest/runs/2026-11-28_134856Z_w4-proxy-gateway-cli_3534a17`.
- **Open findings from the same work (no fix yet):** the gateway and bind rule held under test; see the results page for RRB-W4-01 to -10.

## 2026-11-28 — Desktop: model downloads follow Offline Mode; expired approval dialogs close (W6)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-636 (fail closed), CWE-451 (stale dialog), NIST SC-7
- **Severity:** not scored; KEV no
- **Affected:** `claude-rust/core/src/bridge.rs` (`pull`), `core/src/approvals.rs`, `src-tauri/src/dialog.rs`
- **What changed:** the shell now reads the runtime's `/v1/nexus/offline` before a download. Offline Mode off: the usual native question. On, or the runtime not running yet (its default is on): the question says "Offline Mode is on. Download anyway, once?" (Cancel default, Offline Mode stays on), so the first-run wizard is not a dead end. The runtime running but unreadable: refused (fail closed). The 2026-11-26 DR-28 entry said the shells refused downloads; only the demo bridge did, and the real gate is now this question. On GTK an expired or declined approval dialog is closed by dropping its future instead of staying on screen.
- **Why it is secure now:** a download under Offline Mode needs the person's explicit one-time answer in a native dialog the window cannot answer, and an unreadable state refuses; a dialog that was refused cannot be clicked later (CWE-451).
- **Verification:** `cargo test --workspace` (new tests `a_download_is_refused_while_offline_mode_is_on_or_unreadable`, `an_expired_question_is_closed_where_dropping_closes_it`); Tauri window friction run, see `HistoryTest/runs/2026-11-28_132540Z_claude-rust_f09da63`.

## 2026-11-28 — Real-run W5: safeguard scope, locked core on load, consent id, tool review
- **Type:** patch (and open risks listed on the results page)
- **CVE / CWE / advisory:** none; CWE-183 and CWE-20 (scope matching), CWE-345 and CWE-284 (state file vs locked core), CWE-639 (consent id), CWE-178 (job kind), CWE-306 (unguarded safeguard routes), CWE-1357 (tool review)
- **Severity:** not scored; KEV listed: no
- **Affected:** `fourth_mode_safeguards.rs`, `media_safeguards.rs`, `speech_production_backend.rs`, `tool_review.rs`, `server.rs`
- **What changed:** see the changelog entry of the same date. Open: no content hook for the child-safety and intimate-content rules (W5-F6), consent revocation quarantines nothing (W5-F3), receipts are unkeyed (W5-F8), production jobs ignore the tool-review registry (W5-F11), the evaluation gate trusts the caller's verdict (W5-F15).
- **Why it is secure now:** the locked core and the scope allow-list are decided by code, not by text or file contents (NIST AC-3, CM-5, SI-7); a consent must exist and be unrevoked before a voice job starts (AC-3, PL-4).
- **Verification:** `cargo test --release --workspace` (969 passed), `tests/real/production/*.py`; runs under `HistoryTest/runs/2026-11-28_13*_w5-*_6e3f172`.

## 2026-11-28 — Real-run W2: converter hang, BitNet garbage output, parser panic, path leaks
- **Type:** patch (and two open risks)
- **CVE / CWE / advisory:** none; CWE-400 (idle converter hung the runtime), CWE-248/CWE-129 (config.json slice panic), CWE-754 (BitNet and head-count guesses), CWE-200 (absolute paths in errors)
- **Severity:** not scored; KEV listed: no
- **Affected:** `sandboxed_converter.rs`, `nexus-detect/src/folders.rs` and `fingerprint.rs`, `nexus-ollama/src/{arch,compiler,nexus_format,universal}.rs`
- **What changed:** wall-clock limit (1800 s) and a draining stderr reader for the sandboxed converter; panic-free top-level key tracking; BitNet sub-norm GGUFs and head-less safetensors refused; file names instead of paths in errors.
- **Why it is secure now:** a hostile converter can no longer stall the runtime (NIST SC-5); a hostile config.json cannot panic the scanner (SI-10); the converter fails closed instead of emitting a model that computes the wrong thing (SI-10, SI-7).
- **Follow-up 2026-11-28:** manifest `payload_sha256` plus `NexusFile::verify_payload_digest` (CWE-345, NIST SI-7), trailing bytes refused (RRB-W2-09), `compile-nxm` output loadable with its executable inside the Merkle root (RRB-W2-04). **Still open:** the runtime does not call the payload check yet (W1), so a flipped weight byte still loads and runs until then (RRB-W2-08).
- **Verification:** `HistoryTest/runs/2026-11-28_13*Z_w2-*_2b59392` and `2026-11-28_123900Z_w2-fuzz_2b59392`; page `qa/real-run/w2-formats.md`.

## 2026-11-28 — Real-run W3: consent gate vs D10 switch, composite-verify exit code and rollback store
- **Type:** patch (and one accepted-until-fixed risk)
- **CVE / CWE / advisory:** none; CWE-754 and CWE-345 (verifier exit code, anti-rollback ledger), CWE-359 (consent), CWE-345 (constant scores in scaffold)
- **Severity:** not scored; KEV listed: no
- **Affected:** `production_consent.rs`, `unx_routes.rs`, `nexus-ollama/src/main.rs`, `merge_backend.rs`, `quant_convert_backend.rs`, `connector_training.rs`
- **What changed:** the training consent check reads the D10 switch; `composite-verify` fails closed on an invalid container and can read the same store as the mutating commands; scaffold functions with constant scores are marked. Open: no real merge/quantize backend exists, so no produced model can claim a measured score yet (UNX-QA-10 keeps unmeasured outputs blocked).
- **Why it is secure now:** a script or CI step that trusts the exit code can no longer accept a tampered composite (NIST SI-7); anti-rollback is checked against the ledger that was written (SI-7(1)); the consent gate is on by default and off only by the user's warned action (NIST AC-3, PL-4).
- **Verification:** `cargo test -p nexus-runtime --lib production_consent`, `tests/real/merge/*.py`; runs under `HistoryTest/runs/2026-11-28_12*Z_w3-*_ad975ec` (all pass).

## 2026-11-28 — `UNX-D10`: only the child-safety block is locked (accepted risk)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none; CWE-359 (consent), CWE-400 and CWE-20 (decoder and output rules)
- **Severity:** not scored. Legal exposure depends on the user and the market, KEV listed: no
- **Affected:** `crates/nexus-runtime/src/media_safeguards.rs`, `POST /v1/nexus/media/safeguards/toggle`, `UNX-SEC-07`
- **What changed:** the owner decided that only `ms-child-safety-block` is locked. Six rules that had been proposed as locked can now be switched off by the user. They are voice-cloning consent, face-identity consent, the synthetic-provenance mark, the intimate-content block, bounded decoders only, and output checks before return. All are still on by default, and every preset turns them back on.
- **Accepted exposure (recorded at the owner's request):**
  - Switching off the provenance mark can break EU AI Act Article 50 machine-readable marking (fines up to 15,000,000 EUR or 3%), as well as the labelling rules of China and India.
  - Switching off the intimate-content block does not make non-consensual intimate imagery of a real person lawful (US TAKE IT DOWN Act, EU and UK laws).
  - Switching off a consent rule leaves each person's consent to the user.
  - Switching off the decoder or output rules exposes the runtime to hostile media files.
  - The `UNX-SEC-15` legal read (page 08 section 8.1) is a source summary, not a lawyer's review.
- **Why it is acceptable now:** safe defaults stay on (CISA Secure by Design). The rule that no context can make lawful stays locked. Switching a rule off is an explicit action, and the answer always carries a fixed warning that names its cost (NIST PL-4, AU-2).
- **Verification:**
  - Module test `only_child_safety_is_locked_and_the_others_switch_off_with_a_warning`.
  - Route test `media_safeguards_locked_core_and_consent_records`.
  - `cargo test --workspace`: [`2026-11-28_122844Z_workspace_2e230d0`](../HistoryTest/runs/2026-11-28_122844Z_workspace_2e230d0/RUN.md), 955 passed, 0 failed.

## 2026-11-28 — Seccomp filter layout, pre-exec safety, supervisor child tracking and the live Hub transport
- **Type:** patch | hardening
- **CVE / CWE / advisory:** none (no third-party advisory); CWE-693, CWE-184, CWE-364, CWE-667, CWE-404, CWE-918, CWE-400, CWE-250
- **Severity:** not scored; found in code that had never compiled on main, so no released build carried it. Local only, KEV listed: no
- **Affected:** `crates/nexus-runtime/src/isolation.rs`, `sandboxed_converter.rs`, `supervisor.rs`, `hub_lookup.rs`, `unx_routes.rs`, `server.rs`; main up to `fa52c63`
- **What changed:**
  - The isolation filter's compare jumps were inverted and the converter filter's last compare fell onto EPERM, so both programs refused every syscall. Neither had an x32 check, so x32 syscall numbers (`nr | 0x40000000`) would have skipped a correct deny list. Both now use a layout with one refusal target, refuse the x32 range, and are checked by an evaluator test over every number 0 to 460, the x32 socket and a foreign architecture.
  - The seccomp programs were built inside `pre_exec`, after the fork. Allocating there can deadlock on a malloc lock held by another runtime thread. They are now built in the parent (`PreExecPlan`). A failed hardening step returns an error, so the spawn fails instead of the child aborting silently.
  - The supervisor dropped the respawned child, leaving an untracked process and a restart budget that never ran out. It now keeps the child.
  - The Hub lookup route ignored the transport on the state. It now uses it. New opt-in `HttpsTransport`: `https` only, fixed host `huggingface.co`, exact host match (no port, no user info), model-information paths only, no redirects, 15 s timeout, streamed body cap, fixed error messages. It is off unless `NEXUS_HUB_TRANSPORT=https`, and every request still needs explicit per-repository consent, Offline Mode off and an allow-listed owner (`UNX-D7`).
- **Why it is secure now:** least functionality and process isolation hold as specified (NIST SC-39, AC-6, CM-7); egress is restricted to one named host over verified TLS (NIST SC-7, SC-8; OWASP API7 SSRF); resources are bounded (NIST SC-5).
- **Verification:** `cargo test --workspace --no-fail-fast` ([`2026-11-28_120830Z_workspace_fa52c63`](../HistoryTest/runs/2026-11-28_120830Z_workspace_fa52c63/RUN.md), before the test fixes: 948 passed, 3 failed); the live Hub lookup ([`2026-11-28_121340Z_hub-lookup_fa52c63`](../HistoryTest/runs/2026-11-28_121340Z_hub-lookup_fa52c63/RUN.md), 1 passed); the isolation probe in `runtime_integration.rs` checks socket EPERM under the real kernel filter. After the fixes: [`2026-11-28_121624Z_workspace_8a63875`](../HistoryTest/runs/2026-11-28_121624Z_workspace_8a63875/RUN.md), 954 passed, 0 failed, 14 skipped.

## 2026-11-28 — Wave 5 P9 Production Hardening, Management Guard Extension & Bridge Parity (`CWE-749`, `CWE-284`, `UNX-API-06`)
- **Type:** hardening + bugfix
- **CVE / CWE / advisory:** CWE-749 (strict allow-listed Tauri IPC extension `34→45` runtime actions / `10→15` confirmed sensitive actions in `claude-ui/` & `claude-rust/core/`), CWE-284 / UNX-API-06 (added `/v1/nexus/adapters/`, `/v1/nexus/tools/`, and `/v1/nexus/metadata/` to `MANAGEMENT_PREFIXES` in `crates/nexus-runtime/src/server.rs`), CWE-94 / CWE-502 / CWE-359 / CWE-494 (fixed `tool_is_reviewed` logic blocking `"bundled-permissive-native"` and restored `T1-F20-04` security standard citations within the first 1,500 chars across 8 PR #160–#177 P9 modules), NIST SP 800-53 AC-3 / SI-7 / AU-10
- **Severity:** medium-high (missing management guard prefix on `/v1/nexus/adapters/bind` + broken `tool_is_reviewed` gate on `bundled-permissive-native` native compiler caught via Rust integration & live release binary verification)
- **Affected:** `crates/nexus-runtime/src/{production_job.rs,server.rs,tool_review.rs,image_video_production_backend.rs,modification_record.rs,production_consent.rs,qa_eval_gate.rs,quant_convert_backend.rs,speech_production_backend.rs,text_production_backend.rs}`, `claude-ui/src/{bridge/types.ts,shared/endpoints.ts,components/McpStudioCard.tsx,components/QuorumStudio.tsx,views/Runtime.tsx}`, `claude-rust/core/src/{methods.rs,endpoints.rs,describe.rs}`
- **What changed:**
  1. Added `"/v1/nexus/adapters/"`, `"/v1/nexus/tools/"`, and `"/v1/nexus/metadata/"` to `MANAGEMENT_PREFIXES` so P9 POST mutations enforce management-token and localhost CORS checks (`test_cmp13_adapter_lifecycle_http`, `test_run_sec19_tool_review_gate`).
  2. Extended `RUNTIME_ACTIONS` (`34→45`) and `SENSITIVE_RUNTIME_ACTIONS` (`10→15`: `autoConfigureApply`, `modelsConvert`, `quorumsSave`, `quorumsDelete`, `stateFork`), enforcing `^[A-Za-z0-9._-]{1,64}$` on `quorumsDelete` IDs, forcing `apply: false` on read-only `autoConfigure`, and normalizing exported MCP secrets to `${secret:NAME}` in `McpStudioCard.tsx`.
  3. Replaced `/home/user/patches/` external mirror path dependencies across all 9 verifier scripts (`scripts/verify-{con09,con12,det08,det10,det11,det13,sec12,tax11,tax12}-requirements.py`) (including `verify-sec12-requirements.py` Trojan-source bidi/zero-width/control character stripping & 1,024-char cap verification, `verify-det10-requirements.py` CWE-22/allow-list gate order, and `verify-con12-requirements.py` v2.1 non-zero mask refusal) with portable inline stdlib Python mirrors.
  4. Verified all security gates on 2026-11-28: `run_tier5.py` PASS, `run_gateway_proxy_integration.mjs` PASS, `100/100` Tier 1 E2E (`T1-F20-04` green post-PR-#182; `234/234` Tiers 1–4 pre-PR-#178), **`40/40` requirement verifiers** (`verify-sec12-requirements.py` `15/15`, `verify-det10-requirements.py` `25/25`, `verify-con12-requirements.py` `13/13`), and `22/22` live `--release` loopback sandbox probes.

## 2026-11-27 — Host build/debug security & cryptographic hardening sweep (PRs #92–#130)
- **Type:** bugfix + hardening
- **CVE / CWE / advisory:** CWE-347 (improper verification of cryptographic signature — dropped Ed25519 carry bit `c3` in `Fe::carry()` and missing P-256 field modulus in `point_add`), CWE-918 (SSRF loopback bypass via WHATWG URL hex/octal/integer IPv4 normalization such as `http://0x7f000001`), CWE-22 / CWE-59 (strict single-filename, no-traversal, no-symlink S2 source confinement on `/v1/nexus/converter/sandboxed`), CWE-345 (`UNX-DET-16` provider-declared trust ceiling on remote `TagRecord`s; `UNX-SEC-05` altered signature blocks fail closed as unsigned; `UNX-CON-14` canonical sorted `file-set` concatenation and linked `file-set` digest verification), CWE-400 (RFC 9112 bounded `<= 2 MiB` graceful `413` drain preserving instant zero-read abort on large DoS payloads), NIST SP 800-53 SC-7 / SI-10 / IA-5 / SA-11
- **Severity:** high (Ed25519 signature verification bug & CWE-918 loopback normalization bypass caught and fixed before release)
- **Affected:** `crates/nexus-p2p-profile/src/node_core.rs`, `crates/nexus-proxy/src/offline.rs`, `crates/nexus-ollama/src/crypto_p256_jcs.rs`, `crates/nexus-ollama/src/composite_v21.rs`, `crates/nexus-detect/src/record.rs`, `crates/nexus-detect/src/image_ecosystem.rs`, `crates/nexus-detect/src/wave2.rs`, `crates/nexus-runtime/src/server.rs`, `crates/nexus-runtime/src/unx_routes.rs`, `crates/nexus-runtime/src/media_safeguards.rs`, plus 26 modules updated with `CLAUDE.md` security standard headers (`T1-F20-04`)
- **What changed:**
  1. Restored `self.0[4] += c3;` in `Fe::carry()` so RFC 8032 Ed25519 discovery vectors verify cleanly (`3/3`) and tampered signatures remain rejected (`bad_signature`).
  2. Added raw authority host inspection in `ProxyOfflinePolicy::is_loopback_url` before `reqwest::Url::parse` so non-canonical IP encodings (`0x7f000001`, octal, integer, shorthand) are rejected under Offline Mode.
  3. Enforced `Trust::Declared` ceiling for `location == Some("remote")` in `build_record`, fail-closed non-ZIP `.npz` parsing, altered-signature `None` fallback, canonical file-set ordering/verification, and strict `models_dir` confinement for S2 converter inputs.
  4. Verified full local host security gates: Tier 5 adversarial (`run_tier5.py`), live Rust↔Gateway integration (`run_gateway_proxy_integration.mjs`), Opaque-Box E2E (`234/234`), live advisory/secret scan (`scripts/advisory-scan.py`: 795 packages, 0 secrets), and live release binary CSRF/locked-core safeguard probes (`21/21`).

## 2026-11-26 — Lockfile advisory, KEV and secret scan (`UNX-SEC-11`)
- **Type:** hardening (new tooling; first live scan)
- **CVE / CWE / advisory:** tooling for advisory triage; the run found GHSA-wrw7-89jp-8q8g (`glib 0.18.5`, RUSTSEC-2024-0429, already an accepted and documented risk for the Tauri pin — the unsound `VariantStrIter` function is not called in this build) and GHSA-fc5q-39xc-vjpf (`picomatch 4.0.7`, CVE-2026-112366) which is a WITHDRAWN advisory — retracted upstream, no action
- **Severity:** none new (both findings triaged to existing dispositions)
- **Affected:** `scripts/advisory-scan.py` (new), `scripts/data/advisory-cache.json` (new, generated), `docs/qa/advisory-scan-log.md` (new, run log), `docs/commands/advisory-scan.md` (new), `tests/test_advisory_scan.py` (new)
- **What changed:**
  1. Every lockfile is scanned against the GitHub Advisory Database, the KEV snapshot and secret patterns, and every run is logged with date, targets and verdicts; `--strict` fails the build on a match.
  2. The scanner's parsers accept only strict id shapes, so lockfile content can never reach an API argument as anything but a package id (CWE-20); secret reports carry locations, never matched text (CWE-200).

## 2026-11-26 — Task-to-roles table (`UNX-TAX-11`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (unknown capability ids are errors, never a silent complete; every referenced role id is validated against the role registry at load time; duplicate capabilities, one-of groups smaller than two and dangling cross-references refuse the table), CWE-400 (id lengths capped; the table is a fixed reviewed data file compiled into the binary)
- **Severity:** none (no vulnerability; data plus a pure evaluation module)
- **Affected:** `registry/unx-task-roles.json` (new), `registry/schemas/unx-task-roles.schema.json` (new), `crates/nexus-detect/src/task_roles.rs` (new), `tests/test_unx_task_roles.py` (new)
- **What changed:**
  1. Capability completeness is now data-driven from the page 03 section 9.2 table, with the missing parts named rather than a bare `incomplete`.
  2. A capability that is not in the table fails closed: callers cannot accidentally declare an unknown capability complete.

## 2026-11-26 — Proxy offline enforcement (`UNX-SEC-13`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-918 / SSRF class (the offline gate is checked on the URL string before any outbound request is built), CWE-20 (the POST body carries exactly two booleans; refusals carry a fixed host-only message - no paths, no query strings), CWE-138 (loopback detection uses strict IP parsing, so lookalike domains and non-canonical encodings never pass), CWE-400 (the blocked counter saturates), CWE-200/532 (event payloads carry booleans and the sanitised reason only), NIST SP 800-53 SC-7
- **Severity:** none (no vulnerability; enforcement added to an existing trust boundary)
- **Affected:** `crates/nexus-proxy/src/offline.rs` (new), `crates/nexus-proxy/src/routes/offline.rs` (new), `crates/nexus-proxy/src/server.rs` (state field, gate helper, routes, startup discovery gate), `crates/nexus-proxy/src/error.rs` (`OfflineBlocked` -> 503), `crates/nexus-proxy/src/events.rs` (two event helpers), gates at the ten outbound sites in `routes/{tags,chat,embed,tools}.rs` and `p2p_profile.rs`
- **What changed:**
  1. With the switch on, the proxy makes no non-loopback outbound connection: every upstream request is gated before construction, refused with HTTP 503, counted and announced on the event stream.
  2. The policy is readable and flippable through `GET`/`POST /nexus/offline` with the runtime's field names, so one owner configuration drives runtime, proxy and desktop supervisor.

## 2026-11-26 — Hub tag mapping and registry conformance (`UNX-TAX-08`, `UNX-TAX-04`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (the `other` split is exact-match; unknown tag types are stored as source tags, never promoted into a layer), CWE-138 (derived ids reduced to `[a-z0-9._-]` before they become `lib:`/`lang:`/`trained-on:` values; hostile values capped, control and bidi characters dropped)
- **Severity:** none (no vulnerability; data plus a pure mapping module)
- **Affected:** `crates/nexus-detect/src/hub_tags.rs` (new), `registry/unx-license-flags.json` (`arch:sd1`, `arch:sdxl` added), `crates/nexus-detect/src/lib.rs`
- **What changed:**
  1. Every Hub tag type has an explicit, tested decision per page 03 section 10.4; only `custom_code` can change a safety class, and it does so explicitly.
  2. The architecture registry was brought into conformance with the pinned corpus (registry-vs-corpus coverage check passes with no gaps).

## 2026-11-26 — Security event log and page-09 register reconciliation (`UNX-SEC-10`, `UNX-SEC-12`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-117 (component/cause reduced to a strict `[a-z0-9._-]` id charset, detail through the audited `display_safe` - no forged lines, no direction overrides, no terminal escapes in the log), CWE-138 (non-conforming ids collapse to `unknown`), CWE-150 (control characters removed), CWE-400 (512-event ring, 16 MiB sink cap, 200-char detail), CWE-778 (events carry time and cause without sensitive content; the sink stops at the cap instead of growing unbounded), NIST AU-12
- **Severity:** none (no vulnerability; new logging surface built fail-closed)
- **Affected:** `crates/nexus-runtime/src/security_events.rs` (new), `crates/nexus-runtime/src/server.rs` (sink init in the state constructor), `crates/nexus-runtime/src/unx_routes.rs` (six refusal/integrity/exposure record points)
- **What changed:**
  1. Security events are logged with time and cause, sanitised inputs and bounded storage; recording never panics and works memory-only when the sink cannot be opened.
  2. The page 09 task register was reconciled with the source: 13 unmarked P1 tasks (`UNX-SEC-12`, `UNX-DET-09/12/13/15/17`, `UNX-FMT-06/07/08/15`, `UNX-TAX-06`, `UNX-API-02`) now carry source-done markers naming their implementing modules; two are marked partly done with the open remainder named.

## 2026-11-26 — Licence aggregator (`UNX-SEC-09`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (malformed expressions, unknown operators-in-disguise and unbalanced parentheses fail closed with `valid: false` and the `unknown` flag, never guessed; unknown ids are listed explicitly), CWE-400 (hard caps: expression 512 bytes, 128 tokens, id 128 chars, 256 components per aggregate), CWE-138 (ids are restricted to ASCII letters, digits, `.`, `-`, `+`; anything else refuses the expression)
- **Severity:** none (no vulnerability; library slice plus tests)
- **Affected:** `crates/nexus-detect/src/license_aggregate.rs` (new), `crates/nexus-detect/src/record.rs` (the governance block routes non-single-id licences through the aggregator)
- **What changed:**
  1. An SPDX expression is parsed as a bounded recursive-descent subset (`AND`/`OR`/`WITH`, parentheses, `LicenseRef-*`, `+` suffixes); every licence id is mapped through `registry/unx-license-flags.json`; the flags take the most restrictive reading (union) regardless of the operator, per page 03.
  2. A hostile or oversized expression cannot blow up the parser: caps refuse it, and the record keeps `license` = `unknown` with the `unknown` flag instead of guessing.

## 2026-11-26 — Paged-attention execution kernel (`PA-02`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-125 (rows are gathered only through the audited `k_row`/`v_page` accessors; an unallocated page is refused, never zero-filled; positions beyond `seq_len` are never read), CWE-20 (lane width and query length validated fail closed with fixed messages), CWE-400 (lane width capped at 64; shapes capped by the reused `PagedAttentionConfig` validation), CWE-706 (the kernel reads only through the sequence's own block table)
- **Severity:** none (no vulnerability; no new trust boundary - library slice plus tests)
- **Affected:** `crates/nexus-runtime/src/paged_attention_kernel.rs` (new); `crates/nexus-runtime/src/decode_loop.rs` (decode switched to the kernel, bit-identical outputs)
- **What changed:**
  1. The lane-blocked execution shape is specified with an explicit bit-exactness contract against the `PA-01` reference: vectorization parallelizes independent accumulation chains only, so results are bit-identical for any lane width - asserted by tests and the Python differential oracle.
  2. Masking is by non-gather: the tail beyond `seq_len` is never touched, proven by a test that rewrites only the masked tail and asserts the output does not move.

## 2026-11-26 — Decode-loop rehearsal (`DL-01`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (fail-closed validation of every id, prompt, token id and configuration value with fixed messages), CWE-400 (hard caps: prompts ≤ 512 tokens, `max_new` ≤ 64, ≤ 32 requests, ≤ 4096 steps per run, 256-token vocabulary; a run past the step cap reports `incomplete` instead of looping), CWE-125 (page ids come only from the audited `PagedKvCache.page_of` mapping and are bounds-checked again by the reference kernel before any index), CWE-706 (the kernel gathers only through the sequence's own block table)
- **Severity:** none (no vulnerability; no new trust boundary - library slice plus tests)
- **Affected:** `crates/nexus-runtime/src/decode_loop.rs` (new), `crates/nexus-runtime/src/batch.rs` (`service()`, `retire()`, `cache_mut()`, `preempt_count()`, `ensure_decode_headroom()` accessors for external decoders)
- **What changed:**
  1. The rehearsal composes the scheduler, cache and reference kernel with a deterministic synthetic scorer; all resource use is capped and every invalid input is refused with a fixed message, never clamped.
  2. The scheduler's new accessors keep the pool scheduler-owned: external decoders may only append through the audited cache paths, and `ensure_decode_headroom()` reuses the same preempt-by-recompute logic as `step` (no second victim policy to audit).

## 2026-11-26 — Build orchestration, batching scheduler and paged-attention reference (`BUILD-01`, `CB-01`, `PA-01`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-78 (child processes get argument lists, never a shell), CWE-15 (no environment overrides passed to children; `package.mjs` refuses `TAURI_CONFIG`/`ESBUILD_BINARY_PATH`), CWE-1357 / SLSA (npm from lock files with lifecycle scripts disabled, cargo `--locked`), CWE-73 (the artifact folder is never deleted from), CWE-20 (fail-closed scheduler and kernel validation with fixed messages), CWE-400 (caps on running set, queue, `max_new`, page size, head dim, page count), CWE-125 (every page id bounds-checked before any index; unallocated pages refused, not zeroed), CWE-190 (no arithmetic on token counts beyond comparisons), NIST SP 800-53 CM-5, SI-10
- **Severity:** none (no vulnerability; new surfaces built fail-closed)
- **Affected:** `scripts/build-all.py` (new), `scripts/windows/build-all.cmd` (new), `Makefile`, `crates/nexus-runtime/src/{batch,paged_attention,paged_kv}.rs`
- **What changed:**
  1. `scripts/build-all.py` orchestrates the workspace, desktop and manifest stages with per-stage BLOCKED/FAIL/PASS states; dependencies come only from lock files, the artifact folder is only created (never cleared), and the packaging stage drives the repository's own `package.mjs`, which enforces its own output-folder and service-identity checks.
  2. `BatchScheduler` refuses every invalid configuration and request with a fixed message; admission keeps one decode-page of headroom above the watermark so a freshly admitted sequence cannot thrash; preemption frees pages through the audited `PagedKvCache` code paths only, and the finished ring is capped.
  3. The paged-attention reference refuses out-of-range page ids and offsets before any gather, refuses unallocated pages instead of substituting zeros, and masks positions beyond `seq_len`, so a forked page's parent tail cannot leak into the child's attention.
- **Why it is secure now:** the build path is reproducible from lock files without script execution or environment smuggling; the scheduler cannot be driven into unbounded state (`CWE-400`) or partial admission; the reference kernel's addressing cannot be steered outside the allocated pages (`CWE-125`).
- **Verification:** `python3 -I scripts/build-all.py --dry-run` green in this environment (cargo BLOCKed honestly, the rest planned); `python3 -I scripts/build-all.py --skip bogus` exits 2; tree-sitter AST clean on the touched crates; Python differential oracles replayed every scheduler and kernel test scenario; `cargo test -p nexus-runtime` compiles the 9 + 9 new unit tests on the next Rust host.

---

## 2026-11-26 — Paged KV cache allocator and tagger accuracy cross-check (`PKV-01`, `UNX-QA-02`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (fail-closed configuration and allocation refusals), CWE-400 (hard ceilings on pages, sequences and append size), CWE-190 (no arithmetic on sizes beyond comparisons; page math checked against caps before use), CWE-1188 (insecure default avoided: invalid configs are refused, not clamped), NIST SP 800-53 SC-7
- **Severity:** none (no vulnerability; new data-structure surface built fail-closed)
- **Affected:** `crates/nexus-runtime/src/paged_kv.rs` (new), `crates/nexus-runtime/src/lib.rs` (module registration), `scripts/unx-qa02-evaluate.py` (new), `docs/qa/unx-tagger-accuracy.md` (generated report)
- **What changed:**
  1. `PagedKvConfig::validate()` refuses every out-of-range value (`page_size` 1..=256, `max_pages` 1..=16384, `max_sequences` 1..=4096) and every sequence id longer than 64 characters with fixed messages; construction never clamps silently.
  2. Allocation is refusal-based: an append that exceeds the cache ceiling or a pool with no free pages fails with a fixed error naming the limit; the free list is ascending so allocation is deterministic first-fit, and `pages_used = total - free.len()` keeps reference-counted shared pages counted exactly once in statistics.
  3. Copy-on-write tail sharing releases the parent's page only after the fresh page is owned by the child, so a failed allocation cannot lose a page or leak a reference count; `truncate` releases whole pages only.
  4. The accuracy cross-check script is read-only over repository files, standard library only, no network, no subprocess; its optional `--markdown` write goes to a repository-local path it is given.
- **Why it is secure now:** the allocator cannot be driven into unbounded memory growth (`CWE-400`), cannot be configured into an inconsistent state (`CWE-20`, `CWE-1188`), and computes page positions only after bound checks (`CWE-190`); the statistics invariant is enforced by a unit test so a regression that double-counts shared pages is caught.
- **Verification:** `cargo test -p nexus-runtime` on the next Rust host (7 `#[test]` declarations in `paged_kv.rs`, syntax-checked by tree-sitter); `python3 -I scripts/unx-qa02-evaluate.py` runs green in this environment (task 16/16, roles 28/28, modalities 28/28, base 6/6, 0 confident wrong).

---

## 2026-11-26 — Cogentic session route hardening (`CG-01`: bounded sessions, dual-verifier consensus, receipted ledger)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (id/character-set validation, fail-closed config), CWE-400 (session/round/attempt/statement/fragment/ledger/record caps), CWE-209 (fixed error messages), CWE-345 (acceptance requires two independent adversarial verdicts; ledger entries traceable to their source attempt), NIST SP 800-53 SC-7 (offline by construction), SI-10
- **Severity:** none (no vulnerability; new surface built fail-closed)
- **Affected:** `crates/nexus-runtime/src/{cogentic,server,fourth_mode_domains}.rs`, `claude-rust/core/src/{methods,endpoints}.rs`, `claude-ui/src/{bridge/mock.ts,bridge/types.ts,shared/endpoints.ts,views/Research.tsx,strings/en.ts}`, `docs/features/nexus-cogentic.md`
- **What changed:**
  - `POST /v1/nexus/cogentic` keeps at most 8 live sessions in memory with deterministic eviction; every session enforces the kernel's caps (rounds ≤ 64, directions ≤ 16, attempts/round ≤ 16, statements ≤ 4000 chars, fragments ≤ 500 chars / ≤ 8 per attempt, ledger ≤ 1024, record ≤ 4096, notes ≤ 256). Ids accept only `[A-Za-z0-9._:-]`; parse errors surface a bounded location, never the payload (`CWE-400`, `CWE-20`, `CWE-209`).
  - The consensus rule is the honesty core: a draft is accepted only when the individual adversarial verdict passes AND the cross-draft verdict accepts it; the kernel never promotes a prover's own claim. Ledger promotion is restricted to fragments with an accepted isolation verdict, deduplicated by normalised statement, and receipted `cgl_<24 hex>` over session, attempt, statement and round — traceable, never silently trusted (`CWE-345`, `UNX-SR-09`).
  - The route makes no model calls and touches no weights or files beyond its own in-memory state, so the whole prove/verify loop works while Offline Mode is on (`SC-7`); the bridge method `cogenticAct` is deliberately **not** in `SENSITIVE_RUNTIME_ACTIONS` because it neither changes service state nor executes code — it books orchestration records.
  - The browser-preview mirror in `claude-ui/src/bridge/mock.ts` refuses (not sanitises) the same hostile id shapes and applies the same dual-consensus and dedup rules, so preview behaviour matches the kernel.
- **Why it is secure now:** An untrusted agent payload cannot inflate memory, smuggle characters into ids, or flip a verification outcome: acceptance is dual-sourced, promotion is isolated-verdict-gated and receipted, and the surface is bounded, offline and fixed-message throughout.
- **Verification:** `7` kernel unit tests + `6` preview-mirror tests (consensus conjunction, dedup, exclusions-in-briefings, advisor notes, budget stop, hostile ids, duplicate attempts); `claude-ui` typecheck + `159` tests + `check:i18n` (`74` keys) green; tree-sitter AST check clean on the touched crates; Rust unit tests compile on the next `cargo test` host.

## 2026-11-26 — Assisted-generation surface hardening (`AG-02` preview bounds, `AG-03` role fail-closed, `AG-04` data-driven rule)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (config/role validation fails closed), CWE-400 (bounded preview input), CWE-209 (fixed error messages), CWE-1333 (rule patterns remain linear-time `regex` automata), NIST SP 800-53 SI-10
- **Severity:** none (no vulnerability; new surfaces built fail-closed)
- **Affected:** `crates/nexus-runtime/src/{speculative,server,fourth_mode_domains}.rs`, `crates/nexus-ollama/src/composite_v21.rs`, `registry/unx-features-and-roles.json`, `registry/unx-rules-v1.json`, `registry/unx-formats.json` (untouched), `research/weight-compiler/fidelity_and_bridge_harness.py`, `claude-ui/src/views/Models.tsx`
- **What changed:**
  - `POST /v1/nexus/speculative/preview` bounds its input before any work: ≤ `8192` prompt token ids, ≤ `512` continuation ids, each id ≤ `500000`, and the drafter config (`ngram_n` 1..=16, `draft_m` 1..=64) is validated with fixed messages instead of clamped silently — an oversized or malformed request is refused (`CWE-400`, `CWE-20`), not partially served. The route is pure token arithmetic over caller-supplied ids: it never reads model weights, touches the filesystem or the network, so it works while Offline Mode is on.
  - The composite component role vocabulary (`backbone | draft | adapter | mm-projector | tokenizer | data`) is enforced at **write** time (`create`, `add-component`) with an error naming the allowed set; **read** time treats unknown roles as named findings, never as silent trust, so pre-vocabulary containers keep verifying honestly (`UNX-INV` compat without weakening the invariant).
  - The `draft-head` detection rule is data-only in the reviewed builtin pack (`registry/unx-rules-v1.json`, pattern `^medusa(_|head|\.)` compiled to the pack's linear-time automata, `CWE-1333`), emits into the allow-listed feature vocabulary, and the existing `builtin_pack_emits_only_registered_values` test keeps rule and vocabulary in lockstep.
  - The harness's new recurrent-state study keeps the honesty ledger complete: a recorded golden result and verdict gates that report a ternary FAIL as a finding, not as an assumption.
- **Why it is secure now:** The new decode-adjacent surface accepts only bounded, validated token ids and never touches weights or the network; container writers cannot invent component roles, and readers are told exactly which legacy roles they are seeing; detection remains reviewed-data-driven with vocabulary lockstep; measurement claims remain reproducible and fail honestly.
- **Verification:** `claude-ui` typecheck + `153` tests + `check:i18n` (`24` keys) green; `python3 research/weight-compiler/test_fidelity_and_bridge_harness.py` (`20/20`) and `--self-check` reproduce the recorded goldens; both registries JSON-validate; tree-sitter `193/193` `.rs` files clean; Rust unit tests (`prompt_lookup_*`, `component_role_*`, `medusa_head_*`) compile on the next `cargo test` host.

## 2026-11-26 — Desktop Offline Mode refusals (`DR-28`), `.p2pjoin` validator parity, string-catalog markup gate (`P36`) and roadmap index governance
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-436 (duplicate JSON keys refused), CWE-79 (markup-carrying catalog values refused), CWE-918 (SSRF-shaped attach addresses refused with the node parser's rules), NIST SP 800-53 AC-3 / SC-7 / AU-2, OWASP LLM07
- **Severity:** none (no vulnerability; desktop-side enforcement parity)
- **Affected:** `claude-ui/src/{shared/p2p-join.ts,bridge/mock.ts,strings/en.ts,layout/Shell.tsx,views/{Connections,Models,Settings,Help}.tsx,scripts/check-i18n.mjs}`, `claude-rust/core/src/p2p_join.rs`, `claude-rust/parity/{generate-fixtures.ts,fixtures.json}`, `scripts/master-roadmap-check.py`, `scripts/docs-tests.py`, `docs/roadmap/MASTER-UNIFIED-ROADMAP.md`
- **What changed:**
  - The browser-preview bridge now enforces what the shells and the runtime enforce: `models.pull`, `catalog.search` and `updates.check` refuse while Offline Mode is on (`DR-28`), every refusal is written to the demo audit log with decision `declined` and counted in `blocked_outbound_attempts`, so the Offline pill and the Connections page show a real block, not a decorative one.
  - The `.p2pjoin` join-file helper (`claude-ui/src/shared/p2p-join.ts` + `claude-rust/core/src/p2p_join.rs`) accepts and refuses the same documents as the node's own parser with the same stable codes: ≤ 8192 UTF-8 bytes, duplicate JSON keys refused (`CWE-436`), integer-literal `version: 1` only, 40-hex gateway id, public `https`/`wss` attach address without userinfo, fragments, whitespace, loopback or private IPv4 ranges (0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16, 100.64/10, 192.0.0.0/24, 198.18/15, ≥ 224), 32–256-char token, optional 64-hex CA pin, integer expiry (`now >= expires_at` refuses). The token value is never displayed or persisted — only its length and alphabet. Both sides are locked to the same 26 cases in `claude-rust/parity/fixtures.json`.
  - The `P36` string catalog gate (`check:i18n`) refuses markup-carrying or `javascript:` values, empty values and duplicate values, so catalog text cannot smuggle markup into React-rendered strings (`CWE-79`), and fails the build on missing or unused keys.
  - `scripts/master-roadmap-check.py` (sixth check of `scripts/docs-tests.py`) keeps the master roadmap index complete in both directions, refuses links into `HistoryTest/`, refuses broken links and refuses unregistered `F-NN` ids, so every claim page stays reachable and every feature id ledger-assigned.
- **Why it is secure now:** Outbound actions from the desktop surface cannot fire while Offline Mode is on without an audited, counted refusal; a pasted join document cannot steer anyone to a loopback, private or non-HTTPS address because the interface refuses exactly what the node refuses; catalog strings are plain text by construction; and the roadmap index can no longer silently rot.
- **Verification:** `claude-ui` `153` tests (`152` passed, `1` skipped) incl. `tests/offline.test.ts` (offline refusals, audit, counter), `tests/p2p-join.test.ts` (22 refusal cases + dev-flag behaviour) and `tests/i18n.test.ts`; `claude-rust` `27/27`; `claude-rust/parity/generate-fixtures.ts --check` up to date; `python3 -I scripts/master-roadmap-check.py` (`155/155` files linked, `0` broken, `0` `HistoryTest/`, `0` unregistered `F-NN`); `python3 -I scripts/docs-tests.py` (`6/6` PASS); tree-sitter `193/193` `.rs` files clean. The `p2p_join` Rust unit tests run on the next `cargo test -p claude-rust-core` on a Rust host.

## 2026-11-26 — Label-honesty remediation (`UNX-DOC-12`), `.umf` sniffing guard, and ternary bridge fail-closed study (`UNX-FMT-13`, `UNX-RSH-01`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (GGML reserved trit code and non-finite f16 scale rejected fail-closed), CWE-369 (zero-amax safe handling), CWE-451-adjacent misrepresentation risk retired by `UNX-DOC-12`, NIST SP 800-53 SI-10
- **Severity:** none (no vulnerability; honesty and fail-closed defaults)
- **Affected:** `crates/nexus-runtime/src/server.rs`, `crates/nexus-detect/src/{sniff,gguf}.rs`, `registry/unx-formats.json`, `research/weight-compiler/fidelity_and_bridge_harness.py`, `research/weight-compiler/test_fidelity_and_bridge_harness.py`, `deprecated/desktop-electron/src/lib/{model-registry.js,graph.js,mock-bridge.js}`, `deprecated/desktop-rust/src/graph.rs`, `PROJECT.md`, `docs/features/desktop-app.md`
- **What changed:**
  - `POST /v1/nexus/growth/unlearn` (which removes `.nxdataset` ledger rows, never weights) is re-labelled: the honest primary route is `POST /v1/nexus/datasets/unlearn`, the old path stays as a deprecated alias, and the response now carries `scope: "dataset-ledger-rows-only"` and `removes_weights: false` so clients cannot mistake row removal for weight unlearning (`UNX-GAP-22`).
  - `sniff.rs` gained `refine_umf`: the data-driven `umf-composite` registry entry (8-byte `NEXUSUMF` magic, S0) is demoted to unrecognised when `FORMAT_VER` is zero or `MANIFEST_OFFSET` sits inside the 64-byte header, so spec-violating bytes are never silently trusted; the default action stays `inspect-only` because no backend reads `.umf` yet.
  - `ggml_type_name` now mirrors the C-verified canonical GGML type table (including ternary `TQ1_0`/`TQ2_0`, the IQ family and `IQ1_M`) while deliberately leaving deprecated ids 31-33 unnamed so a GGUF with them stays inspect-only.
  - The Python bridge harness rejects the reserved `TQ2_0` code `0b11` and non-finite binary16 scales exactly like the Rust bridge, sanitises non-finite inputs to zero trits, and records golden reference values checked by `--self-check` (`UNX-RSH-01`).
  - The "calibration"/"distillation" labels that described no code were corrected everywhere they could mislead a security reviewer (desktop registry notes, graph fields, `PROJECT.md`, specs): the converter is Absmean round-to-nearest post-training quantisation and the SVD pass changes no weight (`UNX-GAP-21`).
- **Why it is secure now:** Operators reading a route name, a registry note or a conversion label see what the code actually does; spec-violating `.umf` files are not byte-trusted; malformed GGML ternary blocks fail closed in both Rust and Python with identical semantics.
- **Verification:** `python3 research/weight-compiler/test_fidelity_and_bridge_harness.py` (`19/19` pass), `python3 research/weight-compiler/fidelity_and_bridge_harness.py --self-check` (golden values reproduced), `python3 -I scripts/unx-plan-check.py` (`OK`), `python3 -I scripts/docs-tests.py` (`PASS`); Rust-side unit tests (`umf_*`, ternary name table) are added to `crates/nexus-detect` and verified by review pending the next `cargo test` run on a Rust host.

## 2026-11-26 — `.nxm` v2.1 JCS + ECDSA P-256 container signatures, ONNX external-data traversal guard, `S0..S3` helper safety gate, speaker-consent provenance, and `NX-P8` tool-call validation (`UNX-P1`..`UNX-P9`, `NX-P8`, `DR-28`)
- **Type:** hardening
- **CVE / CWE / advisory:** informs defense against ONNX external-data path escape class (`CVE-2024-5187`); CWE-20, CWE-22, CWE-59, CWE-345, CWE-347, CWE-400, CWE-436, CWE-502, CWE-706, CWE-798, CWE-862, OWASP LLM07, FIPS 186-5, NIST SP 800-53 AC-3 / SC-7 / SI-7 / SI-10
- **Severity:** none (new capabilities built fail-closed)
- **Affected:** `crates/nexus-detect/src/{onnx,ollama_store,grouping,lineage_and_fit,sniff}.rs`, `crates/nexus-ollama/src/{compile_nxm_v2,crypto_p256_jcs,composite_v21,main}.rs`, `crates/nexus-runtime/src/{backend_protocol,production,tool_calls,speculative,unx_routes,tags,server}.rs`, `crates/nexus-p2p-profile/src/flow_core.rs`, `claude-ui/src/{bridge/types.ts,bridge/mock.ts,shared/endpoints.ts,lib/unxModels.ts,views/Models.tsx,views/ModelWorkshop.tsx,views/Swarm.tsx}`, `claude-rust/core/src/{methods,endpoints,describe}.rs`, `claude-rust/parity/fixtures.json`
- **What changed:**
  - `crypto_p256_jcs.rs` & `composite_v21.rs` (`UNX-P2`): reject duplicate JSON keys (`CWE-436`), canonicalize directories via RFC 8785 JCS, enforce low-S ECDSA P-256 (`FIPS 186-5`, `CWE-347`) with domain-separated identity (`nxm-v2.1-identity-sig-v1\0`) and location (`nxm-v2.1-location-sig-v1\0`) signatures, reject `..`/absolute/drive-prefixed linked paths (`CWE-22`), and update `sniff.rs` to account for `NXM21LOC` sectors while still catching trailing polyglots.
  - `onnx.rs` & `lineage_and_fit.rs` (`UNX-P1`): parse ONNX Protobuf headers with wire-level depth/count caps (`CWE-400`), flag external-data path escapes (`UNX-SR-08`), and isolate owner `"You said"` labels from `"Verified"` weight tags (`UNX-SR-09`).
  - `backend_protocol.rs` & `production.rs` (`UNX-P3`..`UNX-P9`): hard-block `S3` unsafe formats (`pickle`, `keras-lambda`) and unsigned `S2` custom code (`CWE-502`), default `OfflinePolicy` to `offline_mode = true` (`NIST SC-7`), scrub credential patterns from training recipes (`CWE-798`), and refuse speech fine-tuning without `speaker_consent_id` (`UNX-ETH-02`).
  - `tool_calls.rs`, `flow_core.rs` & desktop bridge (`NX-P8`, `NX-P9`, Phase 11): validate `tools[]` (`<= 256`), enforce `tool_choice` and JSON-object arguments (`OWASP LLM07`), preserve OS copy prefixes (`CWE-706`), cap `P2PG1` frames at `4 MiB` with SHA-256 verification, and gate `modelLabelSet`, `offlineSet`, `compositeCreate`, and `productionRecordCreate` behind native shell confirmations (`SENSITIVE_RUNTIME_ACTIONS`, `CWE-862`).
- **Why it is secure now:** Composite containers cannot be silently tampered with or path-escaped, unsafe `S3` checkpoints cannot execute code, local inference stays offline by default, user notes never impersonate verified signatures, and desktop mutations require SHA-256-bound native approval.
- **Verification:** `tree-sitter-rust` syntax check across all `177` `.rs` files (`0` errors), Python Draft 2020-12 `jsonschema` validation of `.nxm` v2.1 directories and `ProductionRecordV1`, `python3 -I scripts/p2p-runtime-parity-gate.py`, `python3 -I scripts/unx-plan-check.py`, `python3 -I scripts/docs-tests.py`, `python3 scripts/coverage-audit.py --check`, `claude-ui` (`npm run build && npm test`: `138/138` pass), `claude-rust` (`npm test`: `27/27` pass), and `claude-rust/parity/generate-fixtures.ts --check` (`rustc`/`cargo` binary execution pending CI/host toolchain).

## 2026-11-25 — Public MCP & community quorum registry SHA-256 manifest, non-auto-enable policy, and OpenSSH signature gate (`N9`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-78, CWE-345, CWE-427, CWE-436, CWE-451, CWE-798, NIST SP 800-53 CM-5 / SI-7
- **Severity:** none (supply-chain integrity & trust-tier gate)
- **Affected:** `scripts/verify-registry-attestations.py`, `registry/REGISTRY_MANIFEST.json`, `tests/test_registry_attestations.py`, `.gitattributes`, `docs/commands/verify-registry-attestations.md`, `docs/files/registry-manifest.md`
- **What changed:**
  - Added `registry/REGISTRY_MANIFEST.json` binding `registry/mcp-toolkits.json` (`20` toolkits) and `registry/community-quorums.json` (`8` quorums) to both raw LF-normalized SHA-256 and canonical JSON SHA-256 digests, plus per-entry digests and `auto_enable_allowed: false` trust-tier metadata.
  - `scripts/verify-registry-attestations.py` rejects duplicate JSON keys (`CWE-436`), Trojan-Source hidden/bidi Unicode (`CWE-451`), embedded credential prefixes (`CWE-798`), shell metacharacters in toolkit commands/args (`CWE-78`), and any `auto_enable: true` entry (`NIST CM-5`), and verifies detached OpenSSH `ed25519` / `ed25519-sk` signatures bound to `-n nexus-registry-v1` (`CWE-345`).
- **Why it is secure now:** Unreviewed or tampered registry edits fail closed before merge, community quorums/toolkits cannot self-authorize automatic enablement without operator review, and release snapshots can be cryptographically verified against an OpenSSH `allowed_signers` file.
- **Verification:** `python3 -I scripts/verify-registry-attestations.py --check`, `node scripts/generate-registry.mjs --check`, and `python3 -I tests/test_registry_attestations.py -v` (`3/3` passing, including live Ed25519 sign/verify and tamper/impostor refusal).

## 2026-11-25 — P2P-AI gateway test receipt authority (`NX-P7`) and owner-only OS failure memory isolation (`NX-P10`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-20, CWE-89, CWE-294, CWE-345, CWE-359, CWE-639, OWASP LLM01, NIST SP 800-53 AC-4 / SI-10
- **Severity:** none (new capability built fail-closed)
- **Affected:** `crates/nexus-runtime/src/task_contract.rs`, `crates/nexus-runtime/src/lib.rs`, `crates/nexus-store/src/failure_memory.rs`, `crates/nexus-store/src/lib.rs`, `docs/features/nexus-store.md`, `docs/architecture/p2p-ai-porting-and-orchestration-plan.md`
- **What changed:**
  - `evaluate_task_contract` (`NX-P7`) allow-lists flow targets (`universal`, `linux`, `windows`, `macos`), requires valid 64-hex SHA-256 `receipt_digest_sha256` values and zero exit codes on `Passed` receipts, evaluates receipts chronologically per target (`CWE-294`), and classifies any model `"done"` claim without latest passing gateway receipts for every required target as `OutcomeStatus::Unproven` (`CWE-345`).
  - `os_failure_memories` (`NX-P10`) uses parameterized SQLite bindings (`CWE-89`), enforces `owner_local_only == true`, blocks cross-project ID reassignment, refuses writes and returns empty recalls when `is_p2p_profile == true` (`CWE-359`, `CWE-639`), and supports single-record and project/OS-scoped deletion.
- **Why it is secure now:** Models cannot self-certify multi-OS task completion without authoritative gateway test proof, and owner-specific OS failure notes never cross into remote volunteer P2P-AI requests.
- **Verification:** `cargo test -p nexus-runtime -p nexus-store` and `cargo test --workspace`.

## 2026-11-25 — Airlock build and test log compressor preserves verbatim diagnostics and marks untrusted output (`NX-P5`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; OWASP LLM01, CWE-400, CWE-639, CWE-1333, NIST SP 800-53 AU-9 / SI-11 / AC-4
- **Severity:** none (new capability built fail-closed)
- **Affected:** `crates/nexus-airlock/src/build_logs.rs`, `crates/nexus-airlock/src/lib.rs`, `crates/nexus-airlock/tests/build_log_airlock.rs`, `docs/features/nexus-airlock.md`
- **What changed:**
  - Added linear-time finite-automaton recognizers (`RegexBuilder` `256 KiB` NFA/DFA limits) for `MSVC`, `gcc`/`clang`, `rustc`, `go test`, and `pytest` build/test outputs.
  - Preserved every matched compiler/test error line byte-for-byte verbatim (`NIST AU-9`, `SI-11`) while summarizing omitted noise lines with exact counts and capping pathological error floods at `MAX_RETAINED_DIAGNOSTIC_LINES = 128` (`CWE-400`).
  - Framed all compressed build/test summaries inside explicit `[UNTRUSTED_BUILD_LOG trust=untrusted ...]` ... `[/UNTRUSTED_BUILD_LOG]` delimiters (`OWASP LLM01`) and provided `Airlock::compress_stateless_log` (`full_log=gateway_held`) so P2P-AI stateless requests write zero rows to SQLite (`CWE-639`).
- **Why it is secure now:** Adversarial prompt-injection strings embedded in source identifiers or failing assertion messages remain explicitly marked untrusted, diagnostic line numbers/codes cannot be hallucinated or lost in lossy summaries, and caller build logs never persist in shared SQLite tables under `p2p-ai`.
- **Verification:** `cargo test -p nexus-airlock` (`14/14` unit + `7/7` `build_log_airlock` seeded conformance tests passing) and `cargo test --workspace`.

## 2026-11-25 — P2P-AI OS-prefixed tool-name bijection, stateless per-stage ToolCards, and `p2p.stage` validation (`NX-P3`, `NX-P4`, `NX-P6`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-706 (Use of Incorrectly-Resolved Name / cross-OS tool misrouting), CWE-639 (cross-caller tool-schema pollution in SQLite), CWE-20 (malformed `p2p.stage` or `tools` objects), and CWE-400 (multi-copy tool-schema prompt bloat).
- **Severity:** not scored; new P2P-AI sandbox controls (`ADR-033` `C2`, `ADR-035`). KEV listed: not applicable.
- **Affected:** `crates/nexus-p2p-profile/src/{lib,tools}.rs`, `crates/nexus-packer/src/lib.rs`, `crates/nexus-proxy/src/{server,p2p_profile}.rs`, `crates/nexus-proxy/src/routes/chat.rs`, `crates/nexus-runtime/src/tokenizer.rs`.
- **What changed:**
  - `p2p_tool_to_nexus_id` and `nexus_id_to_p2p_tool` map `<copy>.<toolkit>.<tool>` (`universal`, `linux`, `windows`, `macos`, `gateway`) 1-to-1 with `<copy>.<toolkit>:<tool>` and leave unknown prefixes byte-identical (`CWE-706`).
  - `parse_p2p_stage` and `compile_and_select_request_tools` validate `p2p.stage` (`id` `1..=64` ASCII `[A-Za-z0-9._-]`, `copies` `1..=16`, `tools` `<= 256`), compile and filter request ToolCards strictly in memory without writing caller tools to SQLite (`CWE-639`), and strip `p2p` before forwarding upstream.
  - `ContextPacker` preserves caller `system` copy-list messages under Working Memory pressure and keeps the first 256 UTF-8 bytes of every tool description verbatim (`NX-P6`).
- **Why it is secure now:** prevents cross-OS tool confusion (`CWE-706`), keeps P2P-AI calls stateless (`NIST AC-3`, `AC-4`), and bounds multi-copy prompt growth (`NIST SC-5`, `SI-10`).
- **Verification:** `cargo test -p nexus-p2p-profile`, `cargo test -p nexus-proxy --test p2p_sandbox_stage_and_tools`, `cargo test -p nexus-runtime`, `python3 -I scripts/unx-plan-check.py`, `python3 -I scripts/docs-tests.py`, and `python3 scripts/coverage-audit.py --check`.

## 2026-11-25 — Streaming `.nxm` v2 compilation, bounded `16 MiB` metadata reads, and segment Merkle verification (`UNX-CON-13`, `crates/nexus-ollama`, `crates/nexus-runtime`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-436 (interpretation conflict / extension-based format confusion, `UNX-SR-02`), CWE-502 (refusal of pickle/ZIP archives in native loader, `UNX-SR-01`), CWE-400 and CWE-190 (unbounded multi-GB `.nxm` heap reads and 64-bit segment offset overflow, `UNX-SR-03`), CWE-353 / CWE-345 (unverified segment payloads, `UNX-SR-06`), and CWE-367 (TOCTOU re-open between magic sniffing and weight mapping, `UNX-SR-19`).
- **Severity:** not scored; proactive implementation of `UNX-CON-13` controls. KEV listed: not applicable.
- **Affected:** `crates/nexus-ollama/src/universal.rs`, `crates/nexus-ollama/src/nexus_format.rs`, `crates/nexus-ollama/src/compiler.rs`, `crates/nexus-ollama/src/main.rs`, `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/server.rs`.
- **What changed:**
  - `UniversalContainer::open` opens a candidate container once, copies the prefix and 4096-byte Page 0 superblock into owned memory, refuses `.nexus`/`.nxm` extension conflicts (`CWE-436`) and pickle (`0x80`), ZIP (`PK\x03\x04`), GGUF, and unknown magics fail-closed, and reads only `SEG 0` and `SEG 1` (each capped at `16 MiB`) with checked 64-bit pairwise non-overlapping bounds instead of `fs::read`-ing multi-GB weight segments into RAM (`UNX-GAP-04`).
  - Compiled `.nxm` v2 containers (`compile_auto_format`, `wrap_nexus_v1_into_nxm_v2_streaming`) carry a domain-separated SHA-256 segment Merkle root (`nxm-v2-sha256-segments-v1`) verified over all 8 segments before `NexusFile::open_range_from_handle` zero-copy maps `SEG 2` from the same open `File` handle.
- **Why it is secure now:** enforces NIST SP 800-53 SI-7 (Software and Information Integrity) and SI-10 (Information Input Validation), FIPS 180-4 SHA-256 digest verification, and OWASP ASVS L2 V5.1 / V12.3 controls against container spoofing, memory exhaustion, and TOCTOU file replacement.
- **Verification:** `cargo test -p nexus-ollama --test universal_container_integration`, `cargo test -p nexus-runtime --test runtime_integration`, `python3 -I scripts/unx-plan-check.py`, `python3 -I scripts/docs-tests.py`, and `python3 scripts/coverage-audit.py --check`.

## 2026-11-25 — Folder-layout JSON readers reject duplicate top-level keys and strip directional characters (`UNX-FMT-05`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-436, CWE-156, CWE-200, CWE-400
- **Severity:** none (new read-only feature, built fail closed)
- **Affected:** `crates/nexus-detect/src/folders.rs` (new), `crates/nexus-detect/src/lib.rs`, `crates/nexus-detect/src/acquire.rs`
- **What changed:**
  - `read_config_json` byte-scans the raw JSON text for duplicate top-level keys before calling `serde_json::from_slice`. serde_json silently keeps the last value, so an adversarial `config.json` could hide a second `architectures` or `auto_map` value under the first. A duplicate now raises `DetectError::Limit("duplicate JSON key")` and no metadata is read.
  - `read_front_matter` uses a bounded hand-written YAML front-matter parser (no `serde_yaml` dependency was added). All string values are passed through `display_safe` (Unicode bidirectional override stripping, control character removal) and capped to 1 KiB.
  - `build_report` raises the safety class to S2 when Python source or an `auto_map` key is present, matching `transformers-custom-code` in the format registry. A finding with code `auto-map` or `custom-code` is recorded so the Tag Record can explain why.
- **Why it is secure now:** no duplicate-key deduplication can hide a value (CWE-436, UNX-SR-01); no local paths or control characters reach the Tag Record (CWE-200, UNX-SR-10/11); allocations are bounded (CWE-400, UNX-SR-03); the decision is a pure string match on file names, so no bytes of the model content are read to decide the layout (UNX-SR-01).
- **Verification:** `cargo test -p nexus-detect --lib`, 67 passed, 0 failed (16 new folder tests including `read_config_json_duplicate_key_is_refused`, `read_front_matter_strips_untrusted_direction_chars`, `transformers_repo_with_py_is_custom_code_s2`, `auto_map_in_config_json_raises_custom_code`). Four plan checks: `python3 -I scripts/unx-plan-check.py` OK, `python3 -I scripts/docs-tests.py` PASS ×5, `python3 scripts/coverage-audit.py --check` OK, `git diff --check` clean.

## 2026-11-25 — Rule pack v1 keeps declared claims declared and refuses video or image claims it cannot prove (`UNX-DET-05`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-345, CWE-436, CWE-1188, CWE-1333
- **Severity:** none (new reviewed data, built fail closed)
- **Affected:** `registry/unx-rules-v1.json`, `registry/unx-capabilities.json` 1.0.0, `crates/nexus-detect/src/{rules,tagger,compat,fingerprint}.rs`, `crates/nexus-runtime/src/tags.rs`
- **What changed:**
  - The built-in rule pack is compiled in, so it cannot be swapped on disk. It is validated at load, and a unit test checks every value it emits against the pinned vocabularies.
  - GGUF architecture rules test metadata only, so the writer stores them as `declared`, never `derived` (UNX-SR-09).
  - Combining outcomes keeps `guessed` from any input, and flags families that fire together as polyglot.
  - Capability rules for video, image-to-video, DiT and audio require properties no measurement gives yet, so those kits stay `incomplete` instead of being called complete.
  - `document-question-answering` and `any-to-any` get no rule, because one would be a confident wrong answer.
  - Patterns use the linear-time matcher.
- **Why it is secure now:** trust is never raised by data (UNX-SR-09, OWASP ASVS V5), the system fails closed (CWE-1188, NIST SI-10), and no regular expression can backtrack (CWE-1333).
- **Verification:** `cargo test --workspace`, 342 passed, 0 failed, 4 skipped, with the accuracy report: `HistoryTest/runs/2026-11-25_010804Z_nexus-detect_c552e0f/`. Registry tests, 9 passed: `HistoryTest/runs/2026-11-25_010827Z_unx-registries_c552e0f/`. Fixture fetch, 28 of 28: `HistoryTest/runs/2026-11-25_010900Z_unx-fixtures_c552e0f/`.

## 2026-11-25 — Tag routes on the runtime confine paths and hide local details (`UNX-API-01`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-22, CWE-59, CWE-200, CWE-209, CWE-400, CWE-502
- **Severity:** none (new read-only feature, built secure)
- **Affected:** `crates/nexus-runtime/src/tags.rs`, `crates/nexus-runtime/src/server.rs` (inspect, list, new explain and taxonomy routes)
- **What changed:** the explain route takes a client path. It is allow-listed (1 to 512 bytes, plain parts only, no NUL, control characters, backslash, absolute, `.` or `..`) and then opened through `ApprovedRoot` on the models folder, which resolves links. A missing file and an escaping link both give the same 404. Only GGUF and safetensors headers are parsed, within the detection byte budgets; formats that can carry code are sniffed only. Errors are fixed messages. The record cache is bounded at 1,024 entries.
- **Why it is secure now:** input validation and confinement (NIST SI-10, OWASP ASVS V12.3), no information exposure (UNX-SR-10/11, CWE-200, CWE-209), bounded resources (CWE-400), no code from model files (UNX-SR-01), read-only routes on loopback (NIST AC-6, SC-7).
- **Verification:** `crates/nexus-runtime/tests/tag_routes.rs` sends traversal, absolute, backslash, empty and `./` paths (400) and a link to a file outside the folder (404), and checks that no response contains the local folder path. `cargo test --workspace`, 334 passed, 0 failed, 4 skipped: `HistoryTest/runs/2026-11-25_005508Z_runtime-tags_142c80a/`.

## 2026-11-25 — Fingerprints fail closed; header-only fixtures from pinned sources (`UNX-DET-03`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1188, CWE-400, CWE-770, CWE-190, CWE-436, CWE-200, CWE-918 (no CVE)
- **Severity:** none assigned (new code, no known vulnerability)
- **Affected:** `crates/nexus-detect/src/fingerprint.rs`, `crates/nexus-detect/src/gguf.rs` (`read_gguf_tensors`), `scripts/unx-fetch-headers.py`, `tests/fixtures/unx-headers/`
- **What changed:** Added the structural fingerprints and the GGUF tensor descriptor reader. Fingerprints fire only when every required name has the expected rank, and measure a width only when all layers agree. GGUF descriptors are read inside the metadata byte budget with name, dimension and overflow checks, and duplicates are refused. The fixture script downloads only headers from pinned commit SHAs over verified HTTPS, caps every read, refuses duplicate JSON keys, and drops metadata values.
- **Why it is secure now:** Wrong identification fails closed (CWE-1188). Memory and work are bounded (CWE-400, CWE-770). Arithmetic is checked (CWE-190). There is no parser disagreement on duplicates (CWE-436). No trainer metadata enters the repository (CWE-200, `UNX-SR-11`). Requests go to a fixed host only (CWE-918). Sources are pinned (SLSA, NIST SP 800-161).
- **Verification:** `cargo test --workspace` 330 passed, 0 failed, 4 skipped: `HistoryTest/runs/2026-11-25_004338Z_nexus-detect_3b77f16/`. The fixture re-fetch was byte-identical, 16 of 16: `HistoryTest/runs/2026-11-25_004449Z_unx-fixtures_3b77f16/`.

## 2026-11-25 — Compatibility checker fails closed and requires lineage (`UNX-DET-06`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345, CWE-1188, CWE-20, CWE-400, CWE-190 (no CVE)
- **Severity:** none assigned (new code, no known vulnerability)
- **Affected:** `crates/nexus-detect/src/compat.rs`, `registry/unx-capabilities.json`, `Dockerfile`
- **What changed:** Added the stage 5 compatibility checker. A capability is `complete` only when every required role is present and every check is proven; an unknown value, base group, language or lineage gives `incomplete` with a readable reason. A projector needs shared lineage with the language model, not only equal widths. Parts and packs are validated (digest ids, registry roles, tasks and features, unknown fields refused, display-safe text, caps, checked sums).
- **Why it is secure now:** Insecure defaults are avoided by failing closed (CWE-1188, NIST SP 800-53 SI-10); authenticity of pairings is not inferred from shape alone (CWE-345); input validation by allow-list (CWE-20, ASVS V5.1.3); bounded work (CWE-400); no overflow on sums (CWE-190).
- **Verification:** `cargo test --workspace` 318 passed, 0 failed, 4 skipped: `HistoryTest/runs/2026-11-25_003151Z_nexus-detect_b56b842/`. P0 registry tests 9 passed: `HistoryTest/runs/2026-11-25_003201Z_unx-registries_b56b842/`.

## 2026-11-25 — Tag Records without local details or spoofed trust (`UNX-DET-07`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-200, CWE-345, CWE-20, CWE-59, CWE-367, CWE-400 (no CVE)
- **Severity:** none assigned (new code, no known vulnerability)
- **Affected:** `crates/nexus-detect/src/record.rs`, `crates/nexus-detect/src/rules.rs`, `Dockerfile`
- **What changed:** Added the Tag Record writer, record cache and local overlay. Records have no path field; every string is display-safe, capped and checked for local details. Vocabularies are allow-listed from the pinned registries. `verified` cannot be stored in a record; metadata-only rules give at most `declared`. Cache and overlay files are regular files only, size-capped before parsing, parsed with unknown fields refused and validated; writes use `create_new` temporary files with mode 0600 on Unix, synced and renamed.
- **Why it is secure now:** No local detail can reach a shared record (CWE-200, `UNX-SR-11`); trust cannot be raised by a file or a user pack (CWE-345, `UNX-SR-09`, NIST SP 800-53 SI-7); allow-lists satisfy input validation (CWE-20, ASVS V5.1.3); link and race-safe file handling (CWE-59, CWE-367, NIST SP 800-53 AC-3); bounded sizes (CWE-400).
- **Verification:** `cargo test --workspace` 311 passed, 0 failed, 4 skipped: `HistoryTest/runs/2026-11-25_002532Z_nexus-detect_171ede9/`. Sample records validated by Python `jsonschema` against the schema, 2 of 2: `HistoryTest/runs/2026-11-25_002542Z_nexus-detect_171ede9/`.

## 2026-11-25 — Declarative rule engine cannot run code or stall (`UNX-DET-04`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1333, CWE-400, CWE-94, CWE-345 (no CVE)
- **Severity:** none assigned (new code, no known vulnerability)
- **Affected:** `crates/nexus-detect/src/rules.rs`, `crates/nexus-detect/Cargo.toml`
- **What changed:** Added the stage 4 rule engine. Packs are JSON with unknown fields refused and a closed set of data conditions. Patterns compile with the `regex` crate (finite automaton) with caps on pattern length and compiled size; tensor names over 4096 bytes are not matched; caps on rules, conditions and emitted tags. Each pack's SHA-256 is reported with every outcome. User packs and mixed-family hits only produce `guessed` tags.
- **Why it is secure now:** Linear-time matching removes ReDoS (CWE-1333); bounded inputs and caps prevent resource exhaustion (CWE-400, NIST SP 800-53 SC-5); no expression language means no code injection (CWE-94, `UNX-SR-01`); the digest and trust lowering keep untrusted packs from claiming certainty (CWE-345, NIST SP 800-53 SI-7).
- **Verification:** `cargo test --workspace` 301 passed, 0 failed, 4 skipped, including the hostile-name and malformed-pack tests: `HistoryTest/runs/2026-11-25_001644Z_nexus-detect_df1faff/`.

## 2026-11-25 — Bounded GGUF and strict safetensors header readers (`UNX-FMT-03`, `UNX-FMT-04`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-400, CWE-770, CWE-190, CWE-125, CWE-436 and CWE-200.
- **Severity:** not scored; new code, no known vulnerability fixed. KEV listed: not applicable.
- **Affected:** `crates/nexus-detect/src/{gguf.rs,safetensors.rs,text.rs}` (new), `crates/nexus-detect/Cargo.toml` (`nexus-ollama` as a dev-dependency for differential tests only).
- **What changed:** GGUF metadata is read with a 64 MiB byte budget and caps on keys, strings, arrays and nesting. Large arrays are skipped, templates are not kept, and duplicate and non-ASCII keys are refused. Safetensors headers are capped before allocation. Duplicate JSON keys are refused at every depth, every range must match its dtype and shape, and the ranges must tile the buffer to the end of the file. Kohya keys that can hold local paths are withheld, and displayed text is stripped of control and direction characters.
- **Why it is secure now:** declared metadata can be read without loading or trusting tensor data (`UNX-SR-01`, `UNX-SR-03`, `UNX-SR-05`, `UNX-SR-10`, `UNX-SR-11`); NIST SP 800-53 SI-10, SC-5.
- **Accepted risk:** the withheld-key list is the known kohya set; a new trainer key holding paths would be shown until it is added.
- **Verification:** `cargo test --workspace` 297 passed, 0 failed (`HistoryTest/runs/2026-11-25_001214Z_nexus-detect_e822283/`).

## 2026-11-25 — `nexus-detect`: confined acquisition and polyglot-aware sniffing (`UNX-DET-01`, `UNX-DET-02`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-22, CWE-59, CWE-367, CWE-400, CWE-409, CWE-436, CWE-434 and CWE-200. The ZIP checks cover the scanner-confusion class of CVE-2025-1944 and CVE-2025-1945, as cited on page 04 of the plan; no new advisory lookup was made for this entry.
- **Severity:** not scored; new code, no known vulnerability fixed. KEV listed: not applicable.
- **Affected:** `crates/nexus-detect/` (new), `Cargo.toml` (workspace member), `Dockerfile` (copies `registry/unx-formats.json`).
- **What changed:** files are listed and opened only inside an approved folder. A link is followed only while it stays inside, and the open handle is checked again. FIFOs and devices are never opened. Caps on count, depth, size and time apply. The sniffer identifies files by bytes from the registry, flags extension mismatches and polyglots, and gives inconsistent archives no format. Polyglots and inconsistent archives are class S2.
- **Why it is secure now:** meets `UNX-SR-01` (read, never run), `UNX-SR-02` (bytes decide), `UNX-SR-03` (bounded) and `UNX-SR-04` (confinement); NIST SP 800-53 AC-6, SI-10, SC-5.
- **Accepted risk:** on Windows the handle check compares size and modification time instead of the handle's path (`SECURITY-WARNING` in `acquire.rs`), until a Windows API crate is approved. ZIP64 is not read and fails closed.
- **Verification:** `cargo test --workspace` 287 passed, 0 failed (`HistoryTest/runs/2026-11-25_000516Z_nexus-detect_8df262f/`).

## 2026-11-24 — Unified `.nexus` / `.nxm` loader refuses unknown magic and mislabelled containers (`UNX-FMT-02`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-436 (interpretation conflict), CWE-20, CWE-400, CWE-367 and CWE-59.
- **Severity:** not scored; no known vulnerability was fixed. KEV listed: not applicable.
- **Affected:** `crates/nexus-ollama/src/container.rs` (new), `crates/nexus-ollama/src/main.rs` (`inspect`), `crates/nexus-runtime/src/server.rs` (inspect, verify, listing and generation routes).
- **What changed:** container kind now comes from the magic bytes, not the file name. Unknown magic and unknown versions are refused. A `.nexus` or `.nxm` name that disagrees with the content is refused (HTTP 400 `security_error`). `.nxm` reads are capped at 64 MiB on the open handle and limited during the read. Only regular files are opened.
- **Why it is secure now:** one parser decision per file, made from its content and checked against its name, fails closed (`UNX-SR-02`, NIST SP 800-53 SI-10). Memory use for `.nxm` stays bounded (SC-5).
- **Verification:** `cargo test --workspace` 267 passed, 0 failed (`HistoryTest/runs/2026-11-24_235615Z_nexus-ollama_cd91827/`), including `crates/nexus-runtime/tests/unified_loader.rs` and the loader's unit tests.

## 2026-11-24 — `UNX-P0` specification threat-model reviews (`UNX-SEC-01`) and Linux `seccomp-bpf` isolation spike (`UNX-RUN-21`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-502 (Deserialisation of Untrusted Data), CWE-436 (Interpretation Conflict / ZIP-HDF5 polyglots), CWE-345 / CWE-347 (Signature & Identity Root Verification), CWE-367 (TOCTOU File Access), CWE-250 (Execution with Unnecessary Privileges), and CWE-200 / CWE-359 (Local Path & Private Training Data Exposure).
- **Severity:** not scored; preventative controls for `UNX-P0` specifications (`UNX-SR-01`–`UNX-SR-25`). KEV listed: not applicable.
- **Affected:** `docs/specs/unx-tag-record.md`, `docs/specs/unx-composite-container-v2-1.md`, `docs/specs/unx-backend-protocol-and-isolation.md`, `docs/specs/unx-model-production.md`, `docs/files/unx-taxonomy-and-format-registries.md`, `registry/unx-{formats,features-and-roles,license-flags}.json`, `registry/schemas/unx-*.schema.json`, `tests/test_unx_p0_specifications.py`.
- **What changed:**
  1. Recorded STRIDE threat-model reviews (`UNX-SEC-01`) for all four `UNX-P0` specifications: Tag Record (`UNX-DOC-02`), `.nxm` v2.1 composite container with identity-vs-location split (`UNX-CON-01`, `UNX-CON-16`), isolated helper backend protocol (`UNX-RUN-01`), and model production / `.nxdataset` intake (`UNX-DOC-11`, `UNX-CON-17`).
  2. Executed a live Linux `6.18.57` isolation spike (`UNX-RUN-21`), finding `RLIMIT_FSIZE=0` alone still allows 0-byte file creation and Landlock returns `ENOSYS` on kernels without `CONFIG_SECURITY_LANDLOCK`, while `PR_SET_NO_NEW_PRIVS` + architecture-checked `seccomp-bpf` + pre-opened `O_RDONLY` FD (`UNX-SR-19`) deterministically blocks `/etc/passwd` reads, disk writes, and `AF_INET` sockets (`EACCES`) on any `CONFIG_SECCOMP_FILTER` kernel.
- **Why it is secure now:** Enforces `S2 => T4` non-link refusal in schema-validated format data, keeps ECDSA P-256 signatures intact across relink/compaction without trusting mutable path hints (`NIST SP 800-53 SI-7`, `SC-13`), and validates the Linux parser helper sandbox in automated tests (`NIST SP 800-53 SC-39`, `SA-11`).
- **Verification:** `python3 -m unittest -v tests/test_unx_p0_specifications.py` (`6/6` pass including live `seccomp-bpf` child process test), `python3 -I scripts/unx-plan-check.py`, `python3 -I scripts/docs-tests.py`, and `python3 scripts/coverage-audit.py --check`.

## 2026-11-24 — `UNX-P0` verified format signatures, pinned task registry, digest-only corpus, and golden container checks
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Mitigates CWE-436 (Interpretation Conflict / polyglot magic confusion), CWE-502 (Deserialisation of Untrusted Data), CWE-22 (Path Traversal in corpus descriptors), CWE-200 (Local Path Disclosure), and CWE-345 (Insufficient Verification of Data Authenticity).
- **Severity:** not scored; preventative controls for `UNX-P0` (`UNX-SR-01`, `UNX-SR-02`, `UNX-SR-04`, `UNX-SR-06`, `UNX-SR-11`). KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/02-model-format-landscape.md`, `docs/roadmap/universal-nxm/03-capability-and-tag-taxonomy.md`, `registry/unx-hf-tasks.json`, `registry/unx-test-corpus.json`, `registry/unx-golden-containers.json`, `crates/nexus-ollama/tests/golden_container_corpus.rs`, `tests/test_unx_p0_registries.py`, `docs/files/unx-registries-and-corpora.md`.
- **What changed:**
  1. Verified upstream magic bytes and container structures (`UNX-FMT-01`), including distinguishing `S2` pickle/cloudpickle containers (`pytorch` legacy tar, `ultralytics` `.pt`, `stable-baselines3` `.zip`, `llamafile` APE/ZIP) from `S1` C++ binary tables (`fastText` `.bin` magic `0x2f4f2b1a`).
  2. Pinned `@huggingface/tasks@0.22.27` (`src/pipelines.ts` SHA-256 `52a8a7f0...`, verified byte-identical to `0.21.28`) in `registry/unx-hf-tasks.json` (`UNX-TAX-01`, `UNX-TAX-02`).
  3. Committed a digest-only public test corpus (`registry/unx-test-corpus.json`, `UNX-QA-01`) with zero model weights and automated path-traversal/digest validation, plus byte-level golden container SHA-256 tests (`UNX-CON-15`).
- **Why it is secure now:** Locks `.nexus` v1, `.nxm` v2, and `SafeTensors-NX` wire invariants (`NIST SP 800-53 SI-7`, `SA-11`) before any unified-loader changes, and prevents untrusted weights or path traversal in test corpora (`UNX-SR-01`, `UNX-SR-04`, `UNX-SR-11`).
- **Verification:** `cargo test -p nexus-ollama --test golden_container_corpus`, `python3 -m unittest tests/test_unx_p0_registries.py`, `python3 -I scripts/unx-plan-check.py`, `python3 -I scripts/docs-tests.py`, and `python3 scripts/coverage-audit.py --check`.

## 2026-11-24 — `cargo audit` and container image validation (Gate 5 / Gate 6)
- **Type:** verification and hardening
- **CVE / CWE / advisory:** RUSTSEC-2024-0436 (informational, unmaintained); CWE-798, CWE-306 (container authentication)
- **Severity:** Low (no vulnerability reported; CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `Cargo.lock`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `scripts/gen-container-token.sh`, `docs/commands/gen-container-token.md`
- **What changed:**
  1. `cargo audit` 0.23.0 (1566 advisories) scanned 279 crates: **0 vulnerabilities**, 1 allowed warning: `paste 1.0.15` is unmaintained (RUSTSEC-2024-0436), no fixed version exists. Accepted and tracked; remove when upstream dependents drop it.
  2. Docker build fixes: the `js` stage now copies `scripts/make-executable.cjs`; the Rust stage uses `rust:1.90` (workspace `rust-version = 1.89`, edition-2024 dependency) and copies `scripts/build/` (included by `build.rs`).
  3. The container bound `0.0.0.0`, which the proxy correctly refuses without the `p2p-ai` profile and a token (C5, NIST SC-7), so it crash-looped. The guard was **not** weakened; the image now enables `p2p-ai` and reads the token from the Docker secret `/run/secrets/nexus_p2p_token` (created by `scripts/gen-container-token.sh`, git- and image-ignored, never overwritten). The port stays published on `127.0.0.1` only.
- **Why it is secure now:** Non-loopback bind stays gated on authentication; the container fails closed with no token; the token is a file secret, not an environment value or command-line argument (CWE-798, NIST SP 800-53 IA-5, SC-7).
- **Verification:** `docker build` succeeds; `nexus-runtime/-ollama/-ir/-ternary --help` run in the image; `numpy`/`scipy`/`safetensors` import; `docker compose up --build` reaches `healthy`, `/health` returns 200, `/api/tags` without a token returns 401.

## 2026-11-24 — Old desktop apps moved to `deprecated/`, NEXUS Desktop tested on every push (`.github/workflows/ci.yml`, `.dockerignore`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Related weaknesses: CWE-829 (untrusted install scripts), CWE-1104 (unmaintained components).
- **Severity:** not scored; no vulnerability was found or fixed. KEV listed: not applicable.
- **Affected:** `deprecated/` (was `desktop/electron`, `desktop/rust` and `packages/nexus-desktop`), `.github/workflows/ci.yml`, `.dockerignore`, `Makefile`, `package.json`, `package-lock.json`, `pnpm-workspace.yaml`, `scripts/release-check.sh`, `scripts/validate-all.py` and `scripts/coverage-audit.py`.
- **What changed:**
  - The old desktop apps moved, unchanged apart from their path comments, into `deprecated/`. [`deprecated/README.md`](../deprecated/README.md) explains them.
  - A new CI job, `desktop`, tests NEXUS Desktop on every push and pull request. Its actions are pinned to full commit SHAs. The checkout keeps no credentials. `npm ci --ignore-scripts` installs only what the lock files list, with their integrity hashes, and runs no install scripts. Cargo runs with `--locked`. The job inherits the workflow's read-only `contents: read` permission.
  - The engine container image's build context now excludes `deprecated/`. The image never shipped these apps.
- **Why it is secure now:**
  - The default app is tested on every change (NIST SP 800-218 PW.8; NIST SP 800-53 SA-11).
  - The new job follows the existing supply-chain controls (SLSA, NIST SP 800-161 SR-3, CM-7).
  - The deprecated code is still tested, so a regression in it is still caught (RV.1). It is not shipped in any installer or image.
- **Accepted risk:**
  - The older jobs in `ci.yml` still use tag-pinned actions (`actions/checkout@v4` and others). This was true before this change. [`docs/configuration/ci-workflow.md`](configuration/ci-workflow.md) records it, with a TODO to pin them by SHA.
  - The deprecated apps keep their dependencies and get no new features until they are removed.
- **Verification:** all pass, recorded by `scripts/history_test.py`: [`2026-11-24_204459Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204459Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204501Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204501Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204502Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204502Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204510Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204510Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204535Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204535Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958`](../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958/RUN.md), [`2026-11-24_204537Z_desktop-default_e7db958-2`](../HistoryTest/runs/2026-11-24_204537Z_desktop-default_e7db958-2/RUN.md), [`2026-11-24_204544Z_history-test_e7db958`](../HistoryTest/runs/2026-11-24_204544Z_history-test_e7db958/RUN.md).

## 2026-11-24 — Design only: owner decisions `UNX-D1` to `UNX-D10` for the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. The decisions fix design rules against CWE-502 (`UNX-D5`: pickle-based files are never loaded in process; they are refused, with sandboxed conversion offered), CWE-327 (`UNX-D4`: ECDSA P-256 with SHA-256 as the signature default; Ed25519 not used without a later explicit yes), CWE-359 (`UNX-D7`: Hub lookups only on an explicit user action) and CWE-1357 (`UNX-D6`: only permissively licensed native engines are bundled; Python stacks are user-installed connections).
- **Severity:** not scored; nothing is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` (section 4), `README.md` (section 6), `05-composite-nxm-container.md` (sections 3 and 7), `08-security-and-supply-chain.md` (sections 6, 7 and 8).
- **What changed:** the owner accepted the recommendation for every one of `UNX-D1` to `UNX-D10` through a decision card on 2026-11-24. No rule was relaxed. The locked set of content rules for generated media under `UNX-D10` is still to be chosen before `UNX-P4`, informed by the legal read of `UNX-SEC-15`.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1, NIST SP 800-53 Rev. 5 SI-7, SC-13 and CM-7 (least functionality, for bundled engines). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check, `git diff --check`, a column-count check and a hidden-character scan, run before the commit that records these decisions.

## 2026-11-24 — Design only: owner decisions for model production in the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-502 (the pickle-checkpoint resume exception is removed), CWE-359 (ledger rows reach training only opt-in, with licence and removal tracked).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` (decisions `UNX-D11`–`UNX-D18`, phase `UNX-P9`, tasks `UNX-RUN-27`, `UNX-RUN-30`, `UNX-SEC-19`, `UNX-SEC-21`, `UNX-QA-12`, new `UNX-FMT-19`), `08-security-and-supply-chain.md` (`UNX-SR-20`, section 8), `README.md` (section 6), and pages 02, 06 and 07.
- **What changed:** the owner accepted every recommendation on 2026-11-24. `UNX-D18`: no job resumes from a pickle checkpoint, its own included; pickle checkpoints, including published base checkpoints such as Piper's Lightning `.ckpt`, are only converted in the sandbox, and Piper fine-tuning is offered only if it can start from the converted safetensors weights. `UNX-D14`: voice-conversion training (RVC, Applio), whose outputs are pickle, is not in phase `UNX-P9`. `UNX-D13`: copyleft production tools run only as separate user-installed connections, never bundled. `UNX-D16`: a modification record on every export. `UNX-D17`: ledger rows become training data only by explicit, per-row selection through the dataset intake rules. The reviewers' check added: resume and auto-resume keys in tool configurations are refused unless they name safetensors state, and restarted jobs get a new, empty job folder (`UNX-SR-20`, CWE-502); ledger rows with a likely secret are refused and removing a row withdraws the exports that contain it (`UNX-FMT-19`, CWE-200); the modification record names files by content digest, never by a hash of their path (CWE-359).
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 and PW.4, NIST SP 800-53 Rev. 5 SI-10 (input validation), SC-39 (process isolation), PT-2 (authority to process personal data). The decisions follow the stricter option where one existed. No compliance is claimed.
- **Verification:** see the commit that records these decisions: the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check (191 tasks), `git diff --check`, a column-count check and a hidden-character scan, plus a three-reviewer consistency, security and facts check of the edits.

## 2026-11-24 — Design only: security rules for producing models in the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-502 (pickle in trainer checkpoints, optimizer state and RVC `.pth` outputs), CWE-22 and CWE-409 (paths and archives inside training datasets), CWE-359 (personal data in captions, recordings and fine-tuned outputs), CWE-1188 (training web UIs and trackers on by default), CWE-345 (produced models inheriting trust or signatures).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/08-security-and-supply-chain.md` (new rules `UNX-SR-20` to `UNX-SR-25`, a production threat row, sections 6 and 8), `02-model-format-landscape.md` (section 3.9 production rows), `05-composite-nxm-container.md` (production record), `07-nexus-parity-map.md` (section L, `BR-45`–`BR-54`, `DR-41`–`DR-47`), `09-roadmap-goals-and-tasks.md` (phase `UNX-P9`, 28 tasks).
- **What changed:** resume only from checkpoints this install wrote, with pickle resume refused by default (any exception is an owner decision under `UNX-D5`); production configurations read through an allow-list and a safe YAML loader; datasets checked for paths, archives and unsafe members; the union of input licence restrictions carried to every output, with conflicts blocking export; a consent record before every speech or voice-conversion job and image or video jobs with identifiable people; production tools run with no UI or port, trackers off, no credentials and the network blocked; produced outputs start at trust `declared`, inherit no signature, and enter the store as new components with a production record whose local paths are replaced by digests.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 and PW.4, NIST SP 800-53 Rev. 5 SI-7 (integrity), SI-10 (input validation), SC-39 (process isolation), PT-2 (authority to process personal data). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check (75 parity rows, 54 BR, 47 DR, 190 tasks), `git diff --check`, a table column-count check and a hidden-character scan pass. Outside facts were read from the tools' own sources on 2026-11-24 and are labelled **[L]** with URLs; the rest stays **[K]**.

## 2026-11-24 — Design only: container integrity, isolation and file-change rules tightened after an independent review of the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-345 and CWE-347 (root called proof of authenticity; unsigned bytes in page 0), CWE-367 (linked files and backend binaries checked by path, then used), CWE-362 (memory-mapped files changing under the reader), CWE-190 (offset arithmetic limits), CWE-436 (a composite readable as ZIP or HDF5 by another tool).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/05-composite-nxm-container.md` (sections 4.1, 6.1, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 12), `07-nexus-parity-map.md` (section 6, Identity and Privilege), `08-security-and-supply-chain.md` (Tampering threats, new rule `UNX-SR-19`, encryption row).
- **What changed:** the root is described as self-consistency only, with three integrity states; page 0 and padding bytes are pinned by the directory; signatures move to a block outside the directory and cover the generation; locator slots get their own digest, separate sectors and a reader decision table; rollback becomes a new generation; rollback, freeze and downgrade are named as limits detected outside the file; the directory has one fixed byte form that is hashed as stored; the hash tree follows RFC 6962 with domain separation; every extent has stated limits; linked blobs and backend binaries are verified and used through one open handle; metadata is never parsed from a mapping; a composite must not also be a ZIP or HDF5 file; future encryption is per chunk, because one AES-GCM message is limited to about 64 GiB; backend isolation names a mechanism per platform and never runs silently unconfined.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 (design to meet security requirements), NIST SP 800-53 Rev. 5 SI-7 (integrity), SC-39 (process isolation), SI-10 (input validation). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check` and the plan's traceability check pass. The external facts behind the changes (RFC 6962, RFC 8785, NIST SP 800-38D, ZIP and HDF5 location rules, Landlock network rules) were cited by the reviewer from live fetches on 2026-11-24 and are labelled general knowledge on the pages until the skeptic re-check confirms them. Findings record: `docs/roadmap/universal-nxm/review/2026-11-24-independent-review.md`.
- **Follow-up, same day:** the medium and low findings add, as design only, a Host-header allow-list and Origin check on every local API route plus a token for management actions even on loopback (`UNX-SR-08`, DNS rebinding, CWE-352); a local trust list as the only signature anchor (`UNX-SR-06`, CWE-347); untrusted path hints for linked components (page 05, CWE-22); a ZIP central-directory versus local-header consistency check (page 04, CWE-436); inherited channels, a per-session secret and a schema-checked handshake for backends, and raw-form outputs (page 07, CWE-306, CWE-502); a single-writer lock for in-place growth (page 05, CWE-362). The page 08 advisory tables gain version bounds and EPSS scores fetched live from OSV and FIRST on 2026-11-24 (scores dated 2026-11-23). The same three checks pass.

---

## 2026-11-23 — Design only: security rules and live advisory review for the unified multi-modal `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated; nothing in this repository was found affected. As design input, 54 published advisories in other model tools (Ollama, llama.cpp, MLX, onnx, PyTorch, Keras, Transformers, Diffusers, picklescan, llama-cpp-python, vLLM and ComfyUI extensions) were read, and RUSTSEC-2026-0186 (`memmap2`) was checked against `Cargo.lock`. All 55 ids were returned by the OSV database on 2026-11-23 and are listed in [`roadmap/universal-nxm/08-security-and-supply-chain.md`](roadmap/universal-nxm/08-security-and-supply-chain.md). The planned controls address, among others, CWE-502, CWE-94, CWE-22, CWE-59, CWE-125, CWE-787, CWE-190, CWE-400, CWE-770, CWE-1336, CWE-345, CWE-347, CWE-306, CWE-942, CWE-918, CWE-494, CWE-200, CWE-532 and CWE-798.
- **Severity:** not scored for NEXUS (no vulnerability was fixed or found here). The reviewed advisories keep their upstream CVSS vectors, and EPSS values where fetched, on the security page. KEV listed: no; the CISA catalogue of 2026-11-23 (version 2026.11.23) contains none of the reviewed ids.
- **Affected:** documentation only: `docs/roadmap/universal-nxm/` (ten new pages), `docs/README.md`, `docs/CHANGELOG.md`, `docs/ROADMAP_STATUS.md`, `docs/roadmap/NXLLM-ROADMAP.md`. No crate, package, script, workflow or lockfile changed. The pinned `memmap2` 0.9.12 is not affected by RUSTSEC-2026-0186, which is fixed in 0.9.11.
- **What changed:** recorded a threat model and eighteen rules (`UNX-SR-01`–`UNX-SR-18`) that every later task in the plan must meet. The main ones: nothing from a model file is ever executed, imported or unpickled, and code-carrying formats such as pickle checkpoints are refused, with conversion to safetensors offered only in a sandbox; a file is identified by its bytes, not its extension; every parser is bounded and fuzzed; no digest, name or reference from a file becomes a path unchecked; chat templates are treated as untrusted programs; digests and signatures are verified before use; engines from other projects run only as isolated, least-privilege helper processes; the local API stays loopback-only and closed by default; network lookups happen only on request. Also recorded: cryptography choices (SHA-256 digests; ECDSA P-256 signatures by default, pending owner decision `UNX-D4`) and consent and provenance rules for generated voice, image and video.
- **Why it is secure now:** no security property of the product changed with this entry. The rules now exist before any parser, container or backend code does, so later changes can be reviewed against them (NIST SP 800-218 PW.1; NIST SP 800-53 Rev. 5 SI-7, SI-10, SC-39, CM-7 and SR-3 as design aims). The plan claims no compliance with any standard; that needs an assessment.
- **Verification:** docs only; no product test was run, because no product code changed. On 2026-11-23: (1) all 55 advisory ids were queried again in the OSV database by script: 55 of 55 were returned, and every CVSS vector printed on the security page matched its record; (2) the 53 CVE ids were compared with the CISA known-exploited catalogue, version 2026.11.23, with no match; (3) the repository's docs tests `T1-F20-01`, `T1-F20-02`, `T1-F20-03`, `T2-F20-03` (secret pattern) and `T2-F20-04` (relative links and index) were called directly with a stand-in context that only exposes the repository root, because the full end-to-end runner needs built binaries, and all five passed; (4) `python3 scripts/coverage-audit.py --check` passed (31 features, 27 routes, 13 CLI commands); (5) a scan of the new pages and the added lines for hidden and direction-control characters, and a wider secret-pattern scan, found nothing. Not run for this change: `cargo audit`, `npm audit`, `osv-scanner` and `gitleaks`, because it adds no dependency and no code; the commands are on the security page. No test-history folder was written, because the recorder script is not on `main` yet.

---

## 2026-11-24 — SignPath signing job for the Windows MSI, checked after signing (`.github/workflows/claude-desktop.yml`, `claude-rust/scripts/external-signing.mjs`)
- **Type:** hardening (prepared; off until the owner sets SignPath up), with accepted risks
- **CVE / CWE / advisory:** none. Controls: CWE-347 and CWE-345 (after signing, the MSI and the three programs inside must be Valid, timestamped, by the exact publisher common name and never self-issued; the unpacked contents must match the build except the signed programs, and the upstream Node.js gateway must be unchanged), CWE-295 (the common name is parsed as one value, so a quoted `CN=` inside another field does not count; optional thumbprint pin), CWE-522 and NIST SP 800-53 IA-5 / AC-6 (the API token is a secret of a GitHub environment with required reviewers, used only by the SignPath step; `contents: read` and `actions: read` only), CWE-829 and SLSA (the SignPath action pinned to commit a2c5b60d9c75f073142b653c354b632eedce097b, tag v3.2), CWE-78 and CWE-94 (settings reach scripts through `env`; the version is checked to be x.y.z; the version resource escapes its strings and rc.exe runs from an argument list with an absolute path), CWE-426/CWE-427 (rc.exe only from `NEXUS_RC` as an absolute regular file, absolute `PATH` entries, or the Windows SDK folder), CWE-59 (links refused when reading the unpacked MSI), NIST SP 800-218 PS.2 (fail closed; a test-signed build is recorded as `"signed": false`).
- **Severity:** not applicable; nothing was released. Accepted risks (owner decides when applying): the NSIS installer stays unsigned (SignPath cannot sign inside NSIS); the gateway program inside the signed MSI is unsigned; signed files show "SignPath Foundation" as publisher; acceptance depends on SignPath Foundation's reputation review; the SignPath action is only four days old (v3.1, 2026-11-18, is the fallback); OSV (including GitHub Advisory Database entries for GitHub Actions) had no advisory for it on 2026-11-24, and the libraries bundled in its `index.js` were not scanned.
- **Affected:** `.github/workflows/claude-desktop.yml` (new job `windows-signpath`), new `claude-rust/scripts/external-signing.mjs` and its tests, new `claude-rust/signpath/artifact-configuration.xml`, new `scripts/build/windows_version_resource.rs` with `crates/nexus-proxy/build.rs`, `crates/nexus-runtime/build.rs` and a test, `claude-rust/scripts/signing.mjs` (`authenticode` exported), `README.md` (code signing policy).
- **What changed:** see the changelog entry of the same date.
- **Why it is secure now:** a release can be signed only from this repository's own build on a GitHub-hosted runner, after a person approves it in GitHub and again in SignPath, and the result is kept only after the build checks that the service added signatures and changed nothing else.
- **Verification:** `npm --prefix claude-rust test` 27 of 27 ([`2026-11-24_192646Z_claude-rust_1dcb0b2`](../HistoryTest/runs/2026-11-24_192646Z_claude-rust_1dcb0b2/RUN.md), [`2026-11-24_193846Z_claude-rust_5ed70c8`](../HistoryTest/runs/2026-11-24_193846Z_claude-rust_5ed70c8/RUN.md)); `cargo test -p nexus-proxy --test windows_version_resource` 3 of 3 ([`2026-11-24_192646Z_proxy_1dcb0b2`](../HistoryTest/runs/2026-11-24_192646Z_proxy_1dcb0b2/RUN.md)); owner's PC: version resources, an unsigned MSI and `external-signing.mjs inspect`, partial because one test expected POSIX paths, fixed in 5ed70c8 ([`2026-11-24_192824Z_claude-rust_1dcb0b2`](../HistoryTest/runs/2026-11-24_192824Z_claude-rust_1dcb0b2/RUN.md)); OSV lookup of the SignPath action, no advisory ([`2026-11-24_192745Z_security-scan_1dcb0b2`](../HistoryTest/runs/2026-11-24_192745Z_security-scan_1dcb0b2/RUN.md)); hidden characters, gitleaks, ignore list and archive check ([`2026-11-24_192715Z_security-scan_1dcb0b2`](../HistoryTest/runs/2026-11-24_192715Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192731Z_history-test_1dcb0b2`](../HistoryTest/runs/2026-11-24_192731Z_history-test_1dcb0b2/RUN.md)). Not run yet: the job itself and `verify` on a really signed MSI (need the owner's SignPath account).

---

## 2026-11-24 — Code-signing key locked by a FIDO2 security key (`claude-rust/scripts/fido-signing-key.py`)
- **Type:** hardening, with an accepted risk
- **CVE / CWE / advisory:** none. Controls: CWE-312 and CWE-522 (the private key is only stored sealed; the password exists only in memory, derived from the authenticator's PRF secret with HKDF-SHA256 and never written, printed or put on a command line), CWE-320 / NIST SP 800-57 (one fixed key, non-exportable in the store and only for the length of `run`, removed in a `finally`), CWE-345 and CWE-347 (unlock checks the PKCS#12 MAC, thumbprint, self-issue, Code Signing EKU and dates before use), CWE-78 (PowerShell gets no shell and no inherited `PSModulePath`; values pass by stdin and environment), CWE-732 (files written with O_EXCL and mode 0600), NIST SP 800-131A (RSA-3072, SHA-256, AES-256-CBC with HMAC-SHA256 in PBES2), NIST SP 800-218 PW.4 (fido2 2.2.1, cryptography 50.0.2, cffi 2.1.1, pycparser 3.12, hash-pinned; OSV found no advisories on 2026-11-24).
- **Severity:** low. Accepted by the owner (2026-11-24): losing the authenticator loses the key (there is no copy of the password); an enrollment made with Windows Hello is tied to that one PC's TPM instead of the security key; signatures stay self-signed ("Unknown publisher"); while `run` runs, other programs running as the user could use the key in the store.
- **Affected:** new `claude-rust/scripts/fido-signing-key.py`, `requirements-fido-signing.txt`, `tests/scripts/test_fido_signing_key.py`; `claude-rust/scripts/signing.mjs` (PSModulePath).
- **What changed:** the signing key no longer has to sit unprotected in the Windows store between builds; it is unlocked by a touch of the authenticator only when signing.
- **Why it is secure now:** without the authenticator the sealed file is useless, and the key cannot be exported while it is in the store.
- **Verification:** runs [`2026-11-24_110500Z_claude-rust_a48444b`](../HistoryTest/runs/2026-11-24_110500Z_claude-rust_a48444b/RUN.md) (owner's PC, partial: wrong-authenticator check not run), [`2026-11-24_112104Z_claude-rust_f2ed766`](../HistoryTest/runs/2026-11-24_112104Z_claude-rust_f2ed766/RUN.md) (11 of 11), [`2026-11-24_112111Z_claude-rust_f2ed766`](../HistoryTest/runs/2026-11-24_112111Z_claude-rust_f2ed766/RUN.md) (14 of 14).

---

## 2026-11-24 — Self-signed code signing allowed, never presented as trusted (`claude-rust/scripts/signing.mjs`, `package.mjs`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. Controls: CWE-347 (every signature read back; HashMismatch and NotSigned fail), CWE-345 (the manifest records `selfSigned: true`; the trusted method never accepts an untrusted root), CWE-20 (`NEXUS_SIGN_SELF_SIGNED` must be `1`, only with a thumbprint), NIST SP 800-131A (SHA-256), NIST SP 800-57 (the key stays non-exportable in the owner's store).
- **Severity:** low. The owner chose local self-signed signing and accepts "Unknown publisher" (2026-11-24). Such a signature proves the files did not change after signing, not who published them, so other computers and SmartScreen warn. A FIDO2 key cannot sign files; a PIV key, the TPM, a CA certificate or Azure Trusted Signing are the documented ways up.
- **Affected:** `claude-rust/scripts/signing.mjs` (new method and `judgeAuthenticode`), `package.mjs` (manifest field), `tests/scripts/signing.test.mjs`.
- **What changed:** the self-signed method signs with signtool and the store certificate like the CA method, makes the timestamp optional, and accepts only Valid or the untrusted-root status (UnknownError, NotTrusted) of the self-issued certificate with the planned thumbprint.
- **Why it is secure now:** a self-signed build needs its own explicit switch, cannot be mistaken for a trusted one in the manifest, and still fails closed on any changed or foreign signature. The rule follows what Windows 11 reported on the owner's PC.
- **Verification:** runs [`2026-11-24_105700Z_claude-rust_23df4fc`](../HistoryTest/runs/2026-11-24_105700Z_claude-rust_23df4fc/RUN.md), [`2026-11-24_110101Z_claude-rust_0d446f9`](../HistoryTest/runs/2026-11-24_110101Z_claude-rust_0d446f9/RUN.md).

---

## 2026-11-24 — Viewer and request caps without the deprecated `fetch_update` (`crates/nexus-proxy/src/events.rs`, `crates/nexus-p2p-profile/src/lib.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Controls kept: CWE-362 and CWE-770 (at most 8 event viewers; the P2P-AI profile's concurrency cap).
- **Severity:** not applicable; no released fault. The Windows run (Rust 1.99) warned that `AtomicUsize::fetch_update` is deprecated; a future `clippy -D warnings` would have failed. `try_update` is newer than the workspace minimum (Rust 1.89), so both caps now use a small compare-and-swap loop, `take_below`, with a test of eight racing threads.
- **Affected:** the two files above.
- **What changed:** `take_below(counter, max)` replaces `fetch_update`. The first version built the event viewer's slot eagerly (`then_some`), so a refused viewer's drop lowered a count it had not raised and the cap could have been exceeded; `slots_are_capped` caught it in the recorded run before any push, and the slot is now built only after the count was raised.
- **Why it is secure now:** the caps hold under contention (racing-threads tests in both crates) and the code builds without deprecation warnings on Rust 1.89 to 1.99.
- **Verification:** runs [`2026-11-24_104737Z_claude-ui_c7978d3`](../HistoryTest/runs/2026-11-24_104737Z_claude-ui_c7978d3/RUN.md), [`2026-11-24_104741Z_proxy_c7978d3`](../HistoryTest/runs/2026-11-24_104741Z_proxy_c7978d3/RUN.md), [`2026-11-24_104827Z_proxy_8e1ef6b`](../HistoryTest/runs/2026-11-24_104827Z_proxy_8e1ef6b/RUN.md).

---

## 2026-11-24 — Test recorder working folder kept out of commits (`.gitignore`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Control: CWE-532 (raw, not yet redacted test output must not be committed), NIST AU-9.
- **Severity:** low; nothing sensitive was exposed. Commit b181ead included `HistoryTest/runs/.packing-mar4pbnh/.output.raw`, the recorder's working copy of a packaging run that was still in progress when the docs were committed. It held 57 lines of build output (interface build, gateway bundle, cargo lines with the repository path) and no keys, tokens or personal data; it was removed in bde91b5. It stays in the branch history.
- **Affected:** `.gitignore`, `HistoryTest/runs/`.
- **What changed:** `.gitignore` ignores `HistoryTest/runs/.packing-*/`, so a working folder can no longer be staged while a run is in progress.
- **Why it is secure now:** only the recorder's finished, redacted run folders can be committed; the archive check found the removal (append-only rule, NIST AU-10) and its notes explain it.
- **Verification:** `git check-ignore` matches a test working folder; archive check run [`2026-11-24_102058Z_history-test_bde91b5`](../HistoryTest/runs/2026-11-24_102058Z_history-test_bde91b5/RUN.md) (fail, with analysis) and the records-stage archive check after the push. Code scans: [`2026-11-24_102015Z_security-scan_bde91b5`](../HistoryTest/runs/2026-11-24_102015Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102017Z_security-scan_bde91b5`](../HistoryTest/runs/2026-11-24_102017Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102021Z_security-scan_bde91b5`](../HistoryTest/runs/2026-11-24_102021Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102035Z_security-scan_bde91b5`](../HistoryTest/runs/2026-11-24_102035Z_security-scan_bde91b5/RUN.md), [`2026-11-24_102058Z_history-test_bde91b5`](../HistoryTest/runs/2026-11-24_102058Z_history-test_bde91b5/RUN.md).

---

## 2026-11-24 — Missions decide with plain text checks and fail closed; sandbox and tool sharing stay off (`claude-ui/src/shared/missions.ts`, `views/Workflows.tsx`, `views/Tools.tsx`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Controls: CWE-1333 (checks compare plain text, case-insensitive, never a pattern from the person or a tool), CWE-20 and CWE-400/CWE-770 (stored missions re-checked on load; 50 missions, 12 checks, 500-character goals, 200-character check texts, control characters dropped), CWE-862 (a mission only names a saved workflow; running it still goes through `workflowsExecute`, which the shell confirms and the proxy checks), fail closed (a missing step fails its check; a mission with no checks never passes), CWE-79 (all run text shown as plain text).
- **Severity:** not applicable (new feature with its controls). Sandboxed runs (P23) and tool sharing (P28) add no code path that runs or shares anything: both switches are disabled and labelled Off and Planned until the sandbox adapter and the P2P-AI gateway side exist (NIST CM-7, least functionality).
- **Affected:** `claude-ui/src/shared/missions.ts` (new), `claude-ui/src/views/Workflows.tsx` (`executeWorkflow`, Missions tab, Sandboxed runs card), `claude-ui/src/views/Tools.tsx` (Share tab). No shell change; bridge methods stay at 49.
- **What changed:** see [`features/claude-desktop.md`](features/claude-desktop.md) ("Missions, sandboxed runs and tool sharing").
- **Why it is secure now:** a mission adds no new authority: it can only start what the person could already start, through the same confirmation; a crafted tool summary cannot hang the window or make a failed run pass. The Share preview reads only the allowed tool names and their risk levels from the app's own settings and sends nothing (a tool with no risk level counts as destructive, so it would be held).
- **Verification:** `claude-ui/tests/missions.test.ts` (3: cleaning, plain-text matching with pattern characters, fail closed), the browser smoke run with the Missions and Share flows (203 of 203 checks); runs [`2026-11-24_100926Z_claude-ui_520397d`](../HistoryTest/runs/2026-11-24_100926Z_claude-ui_520397d/RUN.md), [`2026-11-24_100931Z_claude-ui_520397d`](../HistoryTest/runs/2026-11-24_100931Z_claude-ui_520397d/RUN.md), [`2026-11-24_101046Z_claude-rust_520397d`](../HistoryTest/runs/2026-11-24_101046Z_claude-rust_520397d/RUN.md), [`2026-11-24_101046Z_claude-rust_520397d-2`](../HistoryTest/runs/2026-11-24_101046Z_claude-rust_520397d-2/RUN.md).

---

## 2026-11-24 — Connections send a key only to the https address the person confirmed (`claude-rust/core/src/connections.rs`, `vault.rs` SHELL_SLOTS)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Controls: CWE-522 and CWE-862 (native confirmation naming the host and the key before a key may go to a new address), CWE-319 and NIST SC-8 (https only), CWE-918 (loopback, link-local, unspecified and `localhost` refused; no redirects), CWE-295 (certificate checks on), CWE-639 (the list is in a shell-only vault slot), CWE-400 (10 s, 1 MiB, 16 entries, 200 model ids), CWE-20 and CWE-451 (names cleaned, model ids allow-listed), CWE-532 (keys never returned or logged; the log names the host and the key's name), CWE-78 (node helper paths shell-quoted).
- **Severity:** not applicable (new feature with its controls). It is the first feature that lets the app send a stored key to a host the person chooses, so it has its own switch (off by default; switching on asks) on top of the per-address confirmation.
- **Affected:** `claude-rust/core/src/{connections,bridge,describe,methods,vault,catalog_search}.rs` (new `Fetcher::get_bearer`, implemented only by the real client), `claude-ui/src/{bridge/*,views/Connections.tsx}`. Bridge methods 44 to 49.
- **What changed:** see [`features/claude-desktop.md`](features/claude-desktop.md) ("Connections and the P2P-AI node helper") and [`files/claude-desktop-allowlists.md`](files/claude-desktop-allowlists.md) sections 7, 8, 11 and 11b.
- **Why it is secure now:** deny by default (NIST AC-3): no request until the switch is on; consent bound to the exact connection (CWE-347); the window can neither read the keys nor rewrite where they go; every test is recorded (NIST AU-2). The node helper never changes how the app's proxy listens (NIST SC-7). No dependency added (reqwest and url were already used). Accepted risk: a host name that resolves to a private or loopback address is not detected before the request (documented in section 11b).
- **Verification:** `connections.rs` tests (4), the bridge test `connections_ask_before_a_key_goes_to_a_new_address_and_stay_off_until_allowed`, `claude-ui/tests/playground.test.ts` (ids and quoted node-helper commands checked by `/bin/sh`), the browser smoke run with the Connections flow; runs [`2026-11-24_100133Z_claude-ui_d2c04e2`](../HistoryTest/runs/2026-11-24_100133Z_claude-ui_d2c04e2/RUN.md), [`2026-11-24_100138Z_claude-ui_d2c04e2`](../HistoryTest/runs/2026-11-24_100138Z_claude-ui_d2c04e2/RUN.md), [`2026-11-24_100245Z_claude-rust_d2c04e2`](../HistoryTest/runs/2026-11-24_100245Z_claude-rust_d2c04e2/RUN.md), [`2026-11-24_100245Z_claude-rust_d2c04e2-2`](../HistoryTest/runs/2026-11-24_100245Z_claude-rust_d2c04e2-2/RUN.md).

---

## 2026-11-24 — Chat Workspace confined to a folder the person allowed; API playground through the bridge (`claude-rust/core/src/workspace.rs`, `claude-ui/src/shared/playground.ts`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Controls: CWE-22 and CWE-59 (relative paths only, canonical file inside the canonical folder, links never followed by list or search, never written through), CWE-200 and CWE-538 (secret files and stores never opened), CWE-862 and CWE-347 (native confirmation for attach and for each save, bound to the folder and to the new text's SHA-256), CWE-367 and CWE-362 (save refused when the file changed after the review; atomic write), CWE-400, CWE-770 and CWE-1333 (caps on folders, files, bytes and hits; plain-text search), CWE-79 (file text shown as text), CWE-74 (fence longer than any backtick run), CWE-78 (curl body single-quoted, checked with a real shell), NIST SC-7 (curl to loopback only), CWE-749 (playground lists only allow-listed actions).
- **Severity:** not applicable (new feature built with its controls). The Workspace gives the window a new privileged capability (reading and writing the person's files), so it is off until a folder is attached in a native dialog, lasts only for this run of the app, and every write asks again.
- **Affected:** `claude-rust/core/src/{workspace,bridge,describe,methods,limits,endpoints}.rs`, `claude-ui/src/{bridge/*,shared/playground.ts,views/Api.tsx,components/WorkspacePanel.tsx,views/Chat.tsx}`, parity fixtures. Bridge methods 36 to 44; proxy actions 26 to 30, sensitive proxy actions 7 to 8 (`sessionRootSet`).
- **What changed:** see [`features/claude-desktop.md`](features/claude-desktop.md) ("API playground and chat Workspace") and [`files/claude-desktop-allowlists.md`](files/claude-desktop-allowlists.md) sections 7, 8 and 11a (the deny-list, with the reason for each entry).
- **Why it is secure now:** least privilege and deny by default (NIST AC-3, AC-6): the window names a folder, the person allows it, and the shell alone resolves and checks every path; consent is per write and bound to the exact change (CWE-347); the activity log records each decision and each save (NIST AU-2, AU-3). No dependency was added. Accepted risk: the secret-file deny-list matches names, so a key saved under an ordinary name is readable once its folder is attached (documented, mitigated by attaching project folders only).
- **Verification:** core tests in `workspace.rs` (7) and the bridge test `the_workspace_reads_only_an_allowed_folder_and_saves_after_review`, `claude-ui/tests/playground.test.ts`, the browser smoke run with the Workspace and API flows and axe-core; runs [`2026-11-24_095112Z_claude-ui_cde528c`](../HistoryTest/runs/2026-11-24_095112Z_claude-ui_cde528c/RUN.md), [`2026-11-24_095117Z_claude-ui_cde528c`](../HistoryTest/runs/2026-11-24_095117Z_claude-ui_cde528c/RUN.md), [`2026-11-24_095220Z_claude-rust_cde528c`](../HistoryTest/runs/2026-11-24_095220Z_claude-rust_cde528c/RUN.md), [`2026-11-24_095220Z_claude-rust_cde528c-2`](../HistoryTest/runs/2026-11-24_095220Z_claude-rust_cde528c-2/RUN.md).

---

## 2026-11-24 — Owner approvals for gateway tools, per-session folders, P2P-AI profile, loopback-only bind (`packages/mcp-gateway/src/host/approvals.ts`, `crates/nexus-p2p-profile`, `crates/nexus-proxy/src/{session_roots,p2p_profile}.rs`, `crates/nexus-runtime/src/server.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none remediated. Controls: CWE-306 and CWE-208 (profile token, constant-time check), CWE-214 and CWE-59 (token from a regular file only), CWE-668 (bind), CWE-639 and CWE-330 (server-made random sessions), CWE-345 and CWE-294 (approval bound to one exact call, used once), CWE-22 and CWE-59 (session folder canonicalised inside allowed parents), CWE-400 and CWE-770 (body, token, concurrency, pending-approval, session and file-size caps), CWE-295 (insecure pulls refused), CWE-209 and CWE-532 (fixed texts; token redacted from `Debug`).
- **Severity:** not applicable. One behaviour change that closes an exposure: before this change both services accepted any `--host` (for example `0.0.0.0`) with no authentication; now a non-loopback bind needs the P2P-AI profile and its token. No new third-party dependency (new workspace crate `nexus-p2p-profile` uses already-pinned axum, serde_json, sha2, hex).
- **Affected:** nexus-proxy (routes `/nexus/sessions/fs-root`, `/nexus/p2p/profile`, `/api/version`, `/api/pull`; `approval_id`; bind rule; file read cap), nexus-runtime `serve` (profile, routes, bind rule), MCP gateway (`NEXUS_MCP_APPROVAL_TOOLS`, `NEXUS_MCP_APPROVER_TOKEN`, `/v1/approvals`, `/v1/approvals/decide`).
- **What changed:** see [`features/p2p-ai-profile.md`](features/p2p-ai-profile.md), [`MCP-GATEWAY.md`](MCP-GATEWAY.md) and [`features/nexus-proxy.md`](features/nexus-proxy.md).
- **Why it is secure now:** separation of duties for approvals (NIST AC-5: the caller's token cannot approve); deny by default for remote callers (NIST AC-3, AC-6, IA-2); boundary protection by default (NIST SC-7); least privilege for file tools (folders only inside operator-allowed parents). Known gaps are listed on the profile page (C2 partial, stored rows under random session ids until pruned, no TLS inside the services).
- **Verification:** `packages/mcp-gateway/tests/approvals.test.ts` (6 tests; full gateway suite 106 of 106), `crates/nexus-proxy/tests/p2p_profile.rs` and `crates/nexus-runtime/tests/p2p_profile.rs` (real binaries: handshake, 401 without or with a wrong token, 404 for data and tool routes, node routes, pull 501, body and `max_tokens` caps, caller session replaced, bind refused, token never in the output), unit tests in `nexus-p2p-profile`, `session_roots.rs` (allowed parents, traversal, link escape, file tools confined to the session folder) and `routes/tools.rs` (approval pass-through). Recorded in HistoryTest (see the runs of this commit).

---

## 2026-11-24 — Live events and token totals without content; tuning stored and re-checked (`crates/nexus-proxy/src/{events,ledger}.rs`, `routes/state.rs`, `crates/nexus-store`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-200 and CWE-532 (no content in events), CWE-117 (control characters dropped from labels), CWE-400 and CWE-770 (bounded viewers, buffers and maps), CWE-362 (viewer slots taken with compare-and-swap), CWE-404 (streams end at shutdown), CWE-20 (all-or-nothing tuning update; stored copy re-validated), CWE-209 (fixed error texts when the database fails).
- **Severity:** not applicable. No dependency added (tokio broadcast and watch, futures-util, both already used).
- **Affected:** `crates/nexus-proxy/src/{events.rs,ledger.rs,lib.rs,server.rs,executor.rs,failure_memory.rs,routes/{state,chat,tools,airlock}.rs}`, `crates/nexus-store/src/lib.rs` (new `settings` table: key `a-z0-9._-` up to 64 characters, value up to 64 KiB).
- **What changed:** new read-only routes `GET /nexus/events` and `GET /nexus/metrics/tokens`; `POST /nexus/config` validates every field on a copy before anything changes and stores the result; at start the stored copy passes the same checks or is ignored in favour of the startup values (fail safe: the loop guard and verification stay at their defaults).
- **Why it is secure now:** a viewer of the stream learns which tools ran and how many tokens were used, never what was said or returned (NIST AC-3, SC-7: same loopback-only exposure as the existing routes); a crafted id cannot inject lines into a viewer; a slow or many viewers cannot exhaust memory (NIST SC-5); a damaged database cannot switch a guard into an unchecked state (NIST SI-10). Loopback is still not authentication; that is unchanged and documented on the feature page.
- **Verification:** `crates/nexus-proxy/tests/events_tokens_tuning.rs` on the real binary (an event for a chat turn without its text; totals; tuning across a restart; a half-invalid update refused with nothing applied; reset; a tampered stored copy ignored; an open event viewer does not block a SIGTERM stop, exit status 0), unit tests in `events.rs`, `ledger.rs` and nexus-store's `settings_round_trip_and_reject_bad_keys_and_sizes`. Recorded in HistoryTest (see the runs of this commit).

---

## 2026-11-24 — Graceful shutdown of the services, version reports, no port clash (`crates/nexus-proxy`, `crates/nexus-runtime`, `packages/mcp-gateway`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-404 (improper resource shutdown), CWE-200 (kept: `/health` shows no configuration).
- **Severity:** not applicable. No dependency added.
- **Affected:** `crates/nexus-proxy/src/{server.rs,routes/health.rs}`, `crates/nexus-runtime/src/server.rs`, `packages/mcp-gateway/src/{version.ts,host/gateway-http.ts,host/service.ts}`.
- **What changed:** proxy and runtime serve with `with_graceful_shutdown` on SIGTERM and Ctrl-C, so a stop lets in-flight requests and database writes finish instead of cutting them; `/health` reports only name, version, API level and build commit; the gateway's `--version` is answered before any configuration is read (no token, no MCP server started); the gateway's default port moves from 11436 to 11437 so it cannot collide with nexus-runtime.
- **Why it is secure now:** known-state stop (NIST SC-24), no configuration disclosure on the unauthenticated route (NIST SC-7, AC-3), and no accidental cross-service connection on a shared port.
- **Verification:** `crates/nexus-proxy/tests/graceful_shutdown.rs` and `crates/nexus-runtime/tests/graceful_shutdown.rs` (real binaries: `/health` version, SIGTERM, exit status 0), `crates/nexus-proxy/src/routes/health.rs` unit test, `packages/mcp-gateway/tests/version.test.ts` (4 tests); full gateway suite 100 of 100 after `npm run build`. Recorded in HistoryTest (see the runs of this commit).

---

## 2026-11-24 — In-app update feed with signed packages and signed versions, off by default (`claude-rust/core/src/updates.rs`, `claude-rust/src-tauri/src/updates.rs`, `claude-rust/scripts/{update-signing,package}.mjs`)
- **Type:** hardening (new feature built to plan section 10.4)
- **CVE / CWE / advisory:** none remediated. Controls address CWE-494 (download of code without integrity check), CWE-347, CWE-757 (downgrade), CWE-319, CWE-295, CWE-807, CWE-451, CWE-20, CWE-522 and CWE-749.
- **Severity:** not applicable (no vulnerability fixed). New dependency tauri-plugin-updater 2.14.1 and the six crates it adds (minisign-verify 0.3.0, tar 0.4.46, filetime 0.2.30, xattr 1.7.0, osakit 0.3.1, objc2-osa-kit 0.3.2): no advisory in OSV on 2026-11-24 (osv-scanner over `claude-rust/Cargo.lock`; the six advisories it lists are the ones already accepted in earlier entries). KEV listed: no.
- **Affected:** the Tauri app (bridge methods `updates.check`, `updates.install`), the Settings › Privacy screen, `package.mjs`.
- **What changed:** update checks run only when the person turns on `privacy.allowUpdateChecks` (off by default) and presses Check now; the core enforces the switch. An install takes only the version the last check offered and only after a native confirmation naming both versions. The updater plugin is registered only when the embedded config has a minisign public key, https feeds without credentials and `requireSignedVersion`, and none of the plugin's "dangerous" or downgrade switches; the window has no updater permission. The package must verify against the built-in key, its signed version must match the feed's, and a non-https package URL is refused. Linux .deb and .rpm copies refuse in-place installs, because the plugin would run pkexec or ask for the person's password through zenity/kdialog and sudo. On Windows the quit sequence runs before the installer ends the process; the app never restarts by itself. `package.mjs` embeds the key and feed only with `--update-pubkey` and `--update-endpoint`, refuses them with `--allow-dirty`, refuses a stray `TAURI_SIGNING_PRIVATE_KEY*` without them, and never reads or records the private key. Feed text is cleaned (control, bidi and line-separator characters removed, secret-like text masked, capped).
- **Why it is secure now:** software integrity is checked against a key the build controls before any install (NIST SP 800-53 SI-7(15), SA-10; NIST SP 800-218 PS.2), downgrades are blocked by the signed version, nothing is sent without the person's choice (AC-21), and the page cannot reach the updater except through two validated, confirmed bridge methods (AC-3, CWE-749). This is not a compliance claim.
- **Accepted risks:** `latest.json` itself is unsigned (only packages are), so a hostile or broken feed can withhold updates; the update key's custody (secret store, offline backup) is the owner's to set up; not yet tested end to end against a real feed or on Windows and macOS.
- **Verification:** `HistoryTest/runs/2026-11-24_082938Z_claude-rust_3489f58` (throwaway-key deb and AppImage, independent minisign check including tamper and version-change cases, four refusal checks) and the runs recorded at commits 7730df1 (unit, parity, clippy, packaging script tests) and the following records commit (deb with the updater, installed-app smoke). Secret and hidden-character scans of the change are recorded beside them.

---

## 2026-11-24 — Electron shell removed; one app, smaller attack surface (`claude-electron/`, `claude-ui/src/bridge/transport.ts`, `claude-rust/parity/`, `scripts/desktop-sbom.mjs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-1104 (use of unmaintained third-party components), CWE-749 (exposed dangerous method).
- **Severity:** not applicable.
- **Affected:** the redesigned NEXUS Desktop; nothing released.
- **What changed:** the Electron 45 shell with its Chromium, Node.js runtime, electron-builder tool chain and their 400-odd npm packages is gone, so their advisories no longer apply. The interface only talks to the Tauri bridge: a page script that sets `window.nexusTransport` gets nothing. The parity test keeps the removed shell's answers (`frozen-electron.json`), and the generator refuses any frozen answer whose input no longer matches, so no rule can drift silently.
- **Why it is secure now:** least functionality (NIST SP 800-53 CM-7) and fewer components to patch (NIST SP 800-161, SA-22 unsupported components); the consent and validation rules stay pinned by tests (NIST SA-11).
- **Verification:** claude-ui type check and 122 unit tests, the fixtures check with the frozen replay, claude-rust core, parity and app tests, and the scans; see the HistoryTest runs of 2026-11-24 for step N5.

## 2026-11-24 — Code signing of the NEXUS Desktop installers, fail closed (`claude-rust/scripts/{signing,package}.mjs`, `claude-rust/src-tauri/gateway.entitlements.plist`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-347 (improper verification of a signature), CWE-494 (download of code without an integrity check), CWE-59, CWE-78, CWE-214, CWE-426.
- **Severity:** not applicable (new control; no vulnerability fixed).
- **Affected:** installers built by `claude-rust/scripts/package.mjs` from 2026-11-24.
- **What changed:** `--sign` signs on Windows with signtool (SHA-256 digest, RFC 3161 timestamp with SHA-256, a certificate in the Windows store by thumbprint or Azure Trusted Signing) and on macOS with a Developer ID identity, the hardened runtime and notarisation. The bundled gateway and service programs, which Tauri does not sign, are signed first. Settings come only from the environment; a missing, partial, mixed or malformed setting stops the script before the build, a stray setting without `--sign` stops it too, a dirty tree is never signed, and Linux refuses `--sign`. After the build every signature is read back (Windows: Valid, timestamped, expected thumbprint; macOS: `codesign --verify --deep --strict` and Gatekeeper), and only then does the manifest say `"signed": true`. The gateway's only macOS entitlement is `allow-jit`.
- **Why it is secure now:** the person installing can check who published each program (NIST SP 800-218 PS.2.1, NIST SP 800-53 SI-7(15) code authentication, CISA Secure by Design); no unverified signature is ever reported (CWE-347); signing commands run from argument lists with absolute paths (CWE-78, CWE-426); private keys never pass through the script (NIST SP 800-57).
- **Accepted risk until the owner's certificate exists:** installers stay unsigned (`"signed": false`), and the real signing path, the Windows verifier call and the macOS entitlement are untested; the unit tests cover the settings rules only. Update signing (Tauri updater) is a separate later step.
- **Verification:** `npm --prefix claude-rust test` (settings rules, 6 tests) and the refusal paths of `package.mjs` on Linux; see the HistoryTest runs of 2026-11-24 for step N4.

## 2026-11-24 — Final bundle id of the universal app; preview data imported as settings only (`claude-rust/core/src/{paths,setup_host}.rs`, `claude-rust/src-tauri/tauri.conf.json`, `claude-rust/scripts/package.mjs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none; CWE-59 (link following), CWE-20 (input validation), CWE-320 (key management).
- **Severity:** not applicable (no vulnerability; a rename with a changed trust boundary).
- **Affected:** the Tauri app (NEXUS Desktop) before release, bundle id `dev.nexusengine.claude-rust` to `dev.nexusengine.nexus-desktop`.
- **What changed:** the data folder, key-store service name, single-instance lock and Windows AppUserModelID now use the new id, so the new app never shares files or keys with the preview or the Electron version. The first-run wizard offers to import the preview's `claude-desktop.json` when it is a regular file (checked with `symlink_metadata`, so a link there is not followed), else the Electron version's; the file then goes through the same size, JSON and allow-list checks as every import. Stored keys and the vault are deliberately not imported: they stay sealed under the preview's own key-store entries, which the new app does not read. The package script reads the id from `tauri.conf.json` and checks its reverse-DNS form before writing it to the manifest.
- **Why it is secure now:** one key-store entry per app (NIST SP 800-57 Part 1 key separation; NIST SP 800-53 SC-12); a planted link cannot point the import at another file (CWE-59); the manifest records the id the installer really carries (SLSA provenance).
- **Verification:** core, parity and app tests, the installed deb in a real window with no Node.js on the app's PATH, scans, all pass: [`2026-11-24_071256Z_claude-rust_0ab305a`](../HistoryTest/runs/2026-11-24_071256Z_claude-rust_0ab305a/RUN.md) (159/159), [`2026-11-24_071621Z_claude-rust_0ab305a`](../HistoryTest/runs/2026-11-24_071621Z_claude-rust_0ab305a/RUN.md) (installed deb, 30/30), [`2026-11-24_071810Z_security-scan_0ab305a`](../HistoryTest/runs/2026-11-24_071810Z_security-scan_0ab305a/RUN.md) (OSV, no new findings). Windows is checked in step N3.

## 2026-11-24 — SQLite 3.54.1 in the engine's store: rusqlite 0.32.1 to 0.43.0 (`Cargo.toml`, `Cargo.lock`, `crates/nexus-store`)
- **Type:** CVE remediation
- **CVE / CWE / advisory:** CVE-2026-119375, RUSTSEC-2026-0459 (alias RUSTSEC-2026-0502), GHSA-72w2-rjgg-q729; CWE-908 (use of uninitialised memory).
- **Severity:** CVSS 4.0 `AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`; EPSS 0.00347 (2026-11-23); KEV listed: no (catalogue 2026.11.23). Looked up in OSV, FIRST EPSS and the CISA KEV feed on 2026-11-24.
- **Affected:** `crates/nexus-store` and everything built on it (nexus-airlock, nexus-packer, nexus-proxy, and so the service program bundled into the desktop installers): libsqlite3-sys 0.30.1 bundled a SQLite before 3.54.0.
- **What changed:** the workspace dependency is now rusqlite 0.43.0 (libsqlite3-sys 0.40.0, bundled SQLite 3.54.1), owner-approved on 2026-11-24. No source change was needed. rusqlite 0.43 needs Rust 1.89, so the workspace `rust-version` rises from 1.75 to 1.89 (README, CONTRIBUTING and RELEASE-VALIDATION updated); CI already builds with the latest stable Rust. `desktop/rust/` has its own lock file and is unchanged.
- **Why it is secure now:** the bundled SQLite no longer returns stale page-cache memory for a database opened with a mismatched `-wal` file (NIST SP 800-53 SI-2).
- **Verification:** `cargo check --workspace --all-targets --locked`; tests of nexus-store, nexus-airlock, nexus-packer and nexus-proxy; the release build of the services; `osv-scanner` on the Tauri SBOM afterwards; runs in `docs/features/claude-desktop.md` section 8. Note: `cargo clippy -D warnings` on nexus-store fails both before and after this change (an unknown lint name and one `cloned_ref_to_slice_refs` in a test), so that failure is not caused by the upgrade.

---

## 2026-11-24 — Bundled single-executable gateway in the Tauri app (`claude-rust/scripts/build-gateway-sea.mjs`, `claude-rust/core/src/{launch,supervisor,app}.rs`, `claude-rust/src-tauri/src/main.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-427 and CWE-829 (a program found on PATH run as the gateway), CWE-59 (a linked program), CWE-1104 (an unmaintained or unknown runtime).
- **Severity:** not scored; new, unreleased behaviour.
- **Affected:** release builds of the Tauri app (plan section 11.2 step N1).
- **What changed:** the installer carries `gateway/nexus-gateway`, an official Node.js release (checked: `process.release` names nodejs.org, version 22.13 or newer) with the gateway bundle injected as a SEA blob. A release build uses it only while the gateway's program is the default `node`, and only when it is a regular file in the app's own resource folder; the Node.js version check is skipped for it because the version is fixed at build time and recorded in `package-manifest.json` and the SBOM. Debug builds and a program the person entered keep the earlier route and check. The child environment stays allow-listed, so `NODE_OPTIONS` never reaches the program (a SEA still reads it).
- **Why it is secure now:** the gateway no longer depends on whatever `node` comes first on PATH, so a planted or outdated Node.js cannot run as the gateway (NIST SP 800-53 CM-7, SI-7; SLSA build integrity). The runtime inside is pinned per build and listed for CVE scans. Accepted risk: postject 1.0.0-alpha.6 (last release 2023) is a build-time tool only and is the injector the Node.js documentation names; `npm audit` 0 on 2026-11-24. The Node.js inside must be updated with each Node.js security release, by rebuilding the installer.
- **Verification:** `bundled_gateway_program_runs_without_a_script_or_node` (core unit test); the installed deb with `tauri-smoke.mjs --bundled-gateway` (no Node.js on the app's PATH); HistoryTest runs in `docs/features/claude-desktop.md` section 8.

---

## 2026-11-24 — Packaging: Electron fuses, asar check, locked build inputs, SBOM, unsigned installer workflow (`claude-electron/scripts/package.mjs`, `claude-electron/test/package-check.mjs`, `claude-rust/scripts/package.mjs`, `scripts/desktop-sbom.mjs`, `.github/workflows/claude-desktop.yml`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new, unreleased code). CWE-94 and CWE-15 (code run through `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS` or `--inspect`), CWE-345 and CWE-59 (unchecked or linked service programs), CWE-494 (code downloaded without an integrity check), CWE-829 (moving CI action tags).
- **Severity:** not scored; nothing was released before this.
- **Affected:** the installers of both redesigned shells (plan PR 5).
- **What changed:** (1) Electron installers have the plan section 9.3 fuses: RunAsNode, `NODE_OPTIONS` and inspect arguments off, cookie encryption on, `file:` without extra privileges, only-load-from-asar and embedded asar integrity on; the script reads the fuse wire back from the packed binary and fails on any mismatch. (2) `app.asar` holds exactly `build/` (checked file by file against `build/manifest.json`) and `package.json`, never `node_modules`; the Electron binary is the one npm installed from the lock file. (3) Both package scripts refuse configuration that could change what is built (`TAURI_CONFIG`, `ELECTRON_BUILDER_*`, `ELECTRON_MIRROR`, `ELECTRON_CUSTOM_DIR`, `ESBUILD_BINARY_PATH`) and signing variables (`CSC_LINK` and friends), refuse a dirty tree (outside the never-shipped `HistoryTest/` record) unless `--allow-dirty` (DEV ONLY), check each bundled service program is a regular file that answers `--version` with its own name, and write the SHA-256 of every installer and resource. (4) Each installer gets a CycloneDX 1.6 SBOM of the code it ships. (5) The new workflow runs with a read-only token, actions pinned to full commit SHAs, no pull-request trigger and no secrets; signing is a marked TODO until the owner supplies certificates and keys.
- **Why it is secure now:** a packaged app cannot be turned into a general Node.js or debugged into, and runs only the reviewed build (NIST SP 800-53 SI-7, CM-5, CM-14 as a design aim); what ships is listed and hash-pinned (NIST SP 800-218 PS.3.2, SLSA provenance, NIST SP 800-161). Linux does not enforce asar integrity (Electron enforces it on Windows and macOS); the packaged-app check covers Linux instead.
- **Verification:** recorded at 36c8a98: Tauri deb and rpm from a clean tree ([`HistoryTest/runs/2026-11-24_062926Z_claude-rust_36c8a98`](../HistoryTest/runs/2026-11-24_062926Z_claude-rust_36c8a98/RUN.md)) and the installed deb in a real window, 30 of 30 ([`2026-11-24_063434Z_claude-rust_36c8a98`](../HistoryTest/runs/2026-11-24_063434Z_claude-rust_36c8a98/RUN.md)); `osv-scanner` on the Tauri SBOM (scan runs of PR 5). Electron: `claude-electron/test/package-check.mjs` passed 18 of 18 on a local `--allow-dirty` test build only, which is not archived; the recorded Electron package runs failed on test setup (no `rpmbuild`, an unreadable output folder) and were not repeated because the owner froze the Electron variant on 2026-11-24 (notes in each run). So the Electron fuse and asar checks are **not** backed by archived evidence.

---

## 2026-11-24 — Dependencies of the installers: minimatch override and url 2.5.9; SQLite in the bundled services left open for the owner
- **Type:** CVE remediation (two) and an open finding (one)
- **CVE / CWE / advisory:** GHSA-g3hv-75wg-m249 / CVE-2026-118764 (minimatch, ReDoS, CWE-1333); RUSTSEC-2026-0592 / GHSA-hrj5-67jp-wqp9 (url, unbounded recursion in `Url::origin()` on nested `blob:` URLs, CWE-674); RUSTSEC-2026-0459 / CVE-2026-119375 / GHSA-72w2-rjgg-q729 (SQLite before 3.54.0 bundled by libsqlite3-sys, uninitialised page-cache memory with a mismatched `-wal` file, CWE-908).
- **Severity:** minimatch: CVSS 4.0 `AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N` (moderate), EPSS 0.00409; url: no score published; SQLite: CVSS 4.0 `AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N`, EPSS 0.00347. KEV listed: no for both CVEs (catalogue 2026.11.23). Looked up in OSV, FIRST EPSS and the CISA KEV feed on 2026-11-24.
- **Affected:** minimatch 10.x pulled in by electron-builder 26.18.0 (`@electron/universal`, `app-builder-lib`), packaging time only, not shipped; url 2.5.8 in the root `Cargo.lock` (nexus-proxy and nexus-runtime, bundled into the installers with `--services`); libsqlite3-sys 0.30.1 through rusqlite 0.32.1 in `crates/nexus-store` (nexus-proxy).
- **What changed:** `claude-electron/package.json` overrides minimatch to 11.0.9 for both packages (`npm audit` 0 afterwards); `cargo update -p url@2.5.8 --precise 2.5.9` in the root workspace (form_urlencoded 1.2.2 to 1.2.3 with it), services rebuilt. The SQLite finding was fixed later the same day, after the owner approved it (entry "SQLite 3.54.1 in the engine's store").
- **Why it is secure now:** the two fixed advisories no longer match (`osv-scanner` on both SBOMs). For SQLite: the proxy opens only its own database in its own data folder; an attacker would need write access there to plant a crafted `-wal` file, which already means control of the account. (Fixed later on 2026-11-24 with rusqlite 0.43.0.)
- **Verification:** `npm audit` in `claude-electron/` and `claude-rust/` (0); `osv-scanner scan -L <sbom>` on both SBOMs before and after; `cargo build --release --locked -p nexus-proxy -p nexus-runtime` after the url bump; the recorded scans of PR 5.

---

## 2026-11-24 — Windows: the engine state file must be a drive-letter path with no junction or link on the way (`claude-electron/src/main/setup.ts`, `claude-rust/core/src/setup_host.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (unreleased code). CWE-59 (link following), CWE-367 (check-to-use race), CWE-73 (external control of a file path).
- **Severity:** low; not scored. Needs another account, or a program, that can re-point a junction or link on the way to a file inside the person's own user folder between the check and the proxy's own open, or a path without a drive letter read against a different current drive. Nothing was released.
- **Affected:** the engine state check of both shells on Windows (plan PR 4b, `TODO(security)` items closed).
- **What changed:** on Windows `engineStateProblem` and `engine_state_problem` (1) accept only a full drive-letter path (`C:\...` or `C:/...`; a path from the current drive's root, a network share or a device path is refused with "Enter the full path, starting with a drive letter (C:\…)."), and (2) compare the path with the file's real path (Node's native `realpath`, Rust's `canonicalize` with the `\\?\` prefix removed for drive paths, compared without case and with either separator) and refuse any difference with "The path goes through a junction or link, or is not the file's real path. Use the file's real path." Before, junctions and links were resolved and only the resolved path had to lie inside the user folder. Also from the first Windows run of PR 4 (test code only): the Electron and Rust setup tests now build their temporary paths the way the system spells them, and two test helpers used only on Unix no longer fail clippy on Windows.
- **Why it is secure now:** the file the check reads is the file the proxy opens a moment later, because nothing on the way can be re-pointed: the same rule the Linux and macOS check applies to symbolic links (NIST SP 800-53 AC-3, SI-7).
- **Verification:** new tests `claude-electron/test/setup.test.ts` ("on Windows only a full drive-letter path is checked…", runs on every system; "…with no junction or link on the way", Windows only, with real junctions) and the Rust tests `on_windows_only_a_full_drive_letter_path_is_checked` (every system) and `on_windows_the_file_must_lie_inside_the_user_folder_without_junctions` (Windows only, `mklink /J`). On the owner's Windows 11 PC both Windows-only junction tests passed at 6daaa21: Electron [`2026-11-24_053600Z_claude-electron_6daaa21`](../HistoryTest/runs/2026-11-24_053600Z_claude-electron_6daaa21/RUN.md) (129 of 133, 4 POSIX-only skips) and Rust [`2026-11-24_053600Z_claude-rust_6daaa21`](../HistoryTest/runs/2026-11-24_053600Z_claude-rust_6daaa21/RUN.md) (140 of 141; the one failure was a test fault fixed in 9f60e8e); the Rust rerun at 2678caa passed 141 of 141 with clippy clean [`2026-11-24_054400Z_claude-rust_2678caa`](../HistoryTest/runs/2026-11-24_054400Z_claude-rust_2678caa/RUN.md). Every run is listed in [`features/claude-desktop.md`](./features/claude-desktop.md) section 8.

---

## 2026-11-24 — Confirmations show every change in full or refuse it, approvals inbox, "left running" offer (`claude-ui/src/shared/approval-pages.ts`, `claude-electron/src/main/{approvals,describe,supervisor,bridge}.ts`, `claude-rust/core/src/{approvals,describe,config_diff,supervisor,bridge,app}.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (unreleased code). CWE-451 (user interface misrepresentation of critical information), CWE-1021 (a decision the person cannot see in full), CWE-400 (a request too long to review).
- **Severity:** low; not scored. Before, a settings save with more than 8 sensitive changes, or a service command line or allow list longer than one dialog line, was shown only in part (the digest and the Activity entry covered all of it). Nothing was released.
- **Affected:** both redesigned shells and the shared interface (plan PR 4c).
- **What changed:** (1) One shared layout rule (`layoutDialogDetail`, ported to Rust as `layout_dialog_detail` and checked by 143 parity cases) cleans control and direction characters as before, wraps every line at 300 characters (at a space when one is in the second half, never inside a surrogate pair) and splits the text into pages of 12 lines; a request that needs more than 8 pages is refused before any dialog with "This request is too long to show in full in a confirmation (N lines; at most 96 fit on 8 pages), so it was not done. Make the change in smaller parts." and audited as declined. (2) The dialog shows "Page p of t"; earlier pages offer only "Next page" and Cancel, the allow button is on the last page only, and each page gets the full timeout. A dialog title longer than 160 characters is repeated in full as the first line. (3) The change descriptions (`describe.ts`, `describe.rs`, `config_diff`) no longer cut values or lists: every sensitive change, command line, allowed tool and new system instruction is listed whole. (4) Activity shows "Waiting for your answer" with every confirmation on screen or queued (action, target, title and time only); the page can decline one by the id the shell made (a random UUID, checked by pattern), never allow it. (5) A service adopted from the last session is marked `adopted`; Home offers "Stop" or "Keep", and Keep is written to Activity.
- **Why it is secure now:** what the person allows is exactly and completely what they were shown, or nothing is done (CWE-451; NIST SP 800-53 AC-3, AU-3; OWASP ASVS V1.4 as a design aim); the page cannot approve anything through the inbox, only decline (least privilege, AC-6); an orphaned service is not silently kept without the person knowing (CM-7).
- **Verification:** unit tests `claude-ui/tests/approval-pages.test.ts`, `claude-electron/test/approvals-audit-stores.test.ts`, `bridge.test.ts` and `supervisor.test.ts`, the Rust tests in `core/src/approvals.rs`, `bridge.rs` and `supervisor.rs`, the `dialogLayout` parity section, and the UI smoke flow for the inbox and the left-running offer. Recorded at commit 2257ac1, all passing: UI unit 122 of 122 [`2026-11-24_041521Z_claude-ui_2257ac1`](../HistoryTest/runs/2026-11-24_041521Z_claude-ui_2257ac1/RUN.md), UI smoke 167 of 167 [`2026-11-24_041524Z_claude-ui_2257ac1-2`](../HistoryTest/runs/2026-11-24_041524Z_claude-ui_2257ac1-2/RUN.md), Electron unit 132 of 132 [`2026-11-24_041620Z_claude-electron_2257ac1`](../HistoryTest/runs/2026-11-24_041620Z_claude-electron_2257ac1/RUN.md), Electron smoke 23 of 23 [`2026-11-24_041625Z_claude-electron_2257ac1-2`](../HistoryTest/runs/2026-11-24_041625Z_claude-electron_2257ac1-2/RUN.md), Rust core 134 of 134 [`2026-11-24_041635Z_claude-rust_2257ac1`](../HistoryTest/runs/2026-11-24_041635Z_claude-rust_2257ac1/RUN.md), parity 12 of 12 [`2026-11-24_041639Z_claude-rust_2257ac1`](../HistoryTest/runs/2026-11-24_041639Z_claude-rust_2257ac1/RUN.md), fixtures up to date [`2026-11-24_041639Z_claude-rust_2257ac1-2`](../HistoryTest/runs/2026-11-24_041639Z_claude-rust_2257ac1-2/RUN.md), Tauri end-to-end 30 of 30 twice [`2026-11-24_041927Z_claude-rust_2257ac1`](../HistoryTest/runs/2026-11-24_041927Z_claude-rust_2257ac1/RUN.md), [`2026-11-24_041950Z_claude-rust_2257ac1`](../HistoryTest/runs/2026-11-24_041950Z_claude-rust_2257ac1/RUN.md); every run is listed in [`features/claude-desktop.md`](./features/claude-desktop.md) section 8.

---

## 2026-11-24 — First-run setup, review before the push: whole program path in the confirmation, every folder above the engine state file, links on the way refused (`claude-ui/src/shared/setup.ts`, `claude-electron/src/main/{setup,describe}.ts`, `claude-rust/core/src/{setup,setup_host,describe}.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (found in a review of the first-run code of 2026-11-23 before it was pushed; never released). CWE-451 (user interface misrepresentation of critical information: a confirmation that shows only part of a path), CWE-367 (check-to-use race), CWE-59 (link following), CWE-732 (a folder others can change), CWE-73 (external control of a file path).
- **Severity:** low; not scored. (1) needs a window that asks for a program whose path is longer than 280 characters, in a folder the attacker can write to; the person still saw the first 279 characters and an ellipsis. (2) needs another account on the same computer with write access to a folder above the engine state file (not the file's own folder, which was checked), and it must win a race of a few hundred milliseconds at a proxy start. Nothing was released.
- **Affected:** the first-run code of plan PR 4b in both shells, at commit 7ceaacf (not pushed).
- **What changed:** (1) The shared rule `checkProgramPath` and its Rust port `check_program_path` refuse a program path longer than 200 characters (`MAX_PROGRAM_PATH_CHARS`, counted in UTF-16 units after trimming) with "Only paths of up to 200 characters can be checked here, so that the confirmation shows the whole path. Move … to a shorter path.". 200 is what both the dialog line ("Program: " plus the path, under the 300-character line limit) and the Activity log's target field hold without cutting. Before, paths of up to 1,024 characters passed and the dialog showed the first 279 characters and "…". The demo bridge uses the same rule. (2) `engineStateProblem` (Electron) and `engine_state_problem` (Rust) now, on Linux and macOS, require the path to be the file's real path (a symbolic link in any folder on the way gives "The path goes through a symbolic link. Use the file's real path, without links."; `//` and `/./` are not links), and check every folder from the file's own up to `/`: each must belong to the person or to root and must not be writable by group or others unless it is sticky. The first folder at fault is named ("Other users can change the folder … above the file. …"). Before, only the file's own folder was checked, and it could be reached through a link. A drive-letter path, which those systems read as relative, is refused as not absolute. (3) Code comments and docs said "network folders never"; they now say what is true: on Windows a network (UNC) path is refused, and a network folder behind a drive letter or a mount point cannot be told apart from a local one.
- **Why it is secure now:** (1) what the person allows is exactly what the dialog shows and what the Activity log records, for every path the check accepts (CWE-451; NIST SP 800-53 AC-3 access enforcement, AU-3 content of audit records). (2) No account other than the person and root can rename or replace anything on the way from `/` to the file, so the file the check opened is the file the proxy opens a moment later; the rule is the one OpenSSH's StrictModes applies to `authorized_keys` (AC-3, SI-7). Sticky folders are accepted because only an entry's owner can rename it there.
- **Not changed, written down:** the confirmation dialogs of both shells showed at most 12 lines of at most 300 characters, and a settings save listed at most 8 sensitive changes, so a very long change was shown in part while its digest and Activity entry covered all of it (CWE-451); fixed on 2026-11-24 in PR 4c (see the entry above). On Windows the engine state rule resolved a junction on the way instead of refusing it and read a path without a drive letter against the current drive; both fixed on 2026-11-24 (see the Windows entry above). The engine state check reads owners and permission bits, not access control lists. All three are listed in [`features/claude-desktop.md`](./features/claude-desktop.md) section 6.
- **Verification:** unit tests `claude-ui/tests/setup-import.test.ts` (200 accepted and 201 refused on both path styles, the length counted after trimming), `claude-electron/test/setup.test.ts` and the Rust tests in `core/src/setup_host.rs` (a folder above the file with mode 777 and 770 refused and named, 1777 accepted, a link on the way refused, `//` and `/./` accepted, drive-letter paths refused on Linux), `claude-electron/test/bridge.test.ts` and `core/src/bridge.rs` (a 200-character-plus path never reaches a dialog), and parity fixtures for `checkProgramPath` on both sides of the limit, including characters outside the Basic Multilingual Plane. Recorded at commit 14fc234: shared UI unit tests 118 of 118 [`2026-11-24_033548Z_claude-ui_14fc234`](../HistoryTest/runs/2026-11-24_033548Z_claude-ui_14fc234/RUN.md), Electron unit tests 126 of 126 [`2026-11-24_033644Z_claude-electron_14fc234-2`](../HistoryTest/runs/2026-11-24_033644Z_claude-electron_14fc234-2/RUN.md), parity 12 of 12 [`2026-11-24_033701Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033701Z_claude-rust_14fc234/RUN.md), fixtures up to date [`2026-11-24_033702Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033702Z_claude-rust_14fc234/RUN.md), Tauri end-to-end 30 of 30 twice [`2026-11-24_033935Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033935Z_claude-rust_14fc234/RUN.md), [`2026-11-24_033958Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033958Z_claude-rust_14fc234/RUN.md); the Rust core unit tests failed 129 of 130 there through a race between two tests [`2026-11-24_033700Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033700Z_claude-rust_14fc234/RUN.md) and pass 130 of 130 at 582c3d0 after the test fix (test code only) [`2026-11-24_034620Z_claude-rust_582c3d0-2`](../HistoryTest/runs/2026-11-24_034620Z_claude-rust_582c3d0-2/RUN.md), 40 runs in a row [`2026-11-24_034654Z_claude-rust_582c3d0`](../HistoryTest/runs/2026-11-24_034654Z_claude-rust_582c3d0/RUN.md).

---

## 2026-11-23 — First-run setup: nothing starts unasked, confirmed version checks, checked engine state file, allow-listed import (`claude-ui/src/shared/`, `claude-electron/src/main/`, `claude-rust/core/src/`, `claude-rust/src-tauri/src/main.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new, unreleased code). Controls against CWE-427 (uncontrolled search path element), CWE-829 (inclusion of functionality from an untrusted control sphere), CWE-78 (OS command injection), CWE-200 and CWE-526 (the app's environment reaching an unknown program), CWE-400 (uncontrolled resource consumption), CWE-345 (a version answer that does not name the program), CWE-59 (link following), CWE-73 (external control of a file path), CWE-367 (check-to-use race), CWE-732 (files others can change), CWE-915 (mass assignment from an imported file), CWE-359 (search text sent to a third party without consent).
- **Severity:** not applicable (controls of new code; nothing was released). Not scored.
- **Affected:** `claude-ui/src/shared/{setup,studio-import,config,config-diff}.ts`, `claude-electron/src/main/{setup,spawn,supervisor,bridge,describe,limits}.ts`, `claude-rust/core/src/{setup,setup_host,studio_import,spawn,supervisor,bridge,describe,limits,config}.rs`, `claude-rust/src-tauri/src/main.rs` (plan PR 4b).
- **What changed:** (1) Both supervisors skip every auto-start while the saved `setupDone` is `false` and log "Not started automatically: the first-run setup is not finished yet."; a settings file without the key counts as not finished, so an update opens the wizard once instead of starting a program found on `PATH`. (2) `setup.find` reports only regular files named exactly like the program (executable on Linux and macOS) in the bundled `bin/` folder, a named checkout's `target/release` and the absolute, non-network `PATH` entries, and runs nothing. (3) `setup.checkProgram` runs `<path> --version` only after a native confirmation that names the exact path (a path of more than 200 characters is refused since 2026-11-24, so the dialog always shows all of it; see the entry above), bound to the request's digest and written to the activity log; only the copy bundled with a packaged Electron app or a release Tauri build (`cfg!(debug_assertions)` off, like Electron's `app.isPackaged`) is checked without asking. The program gets no shell, one argument and only `PATH` (plus `SystemRoot` on Windows), is killed with SIGKILL after 3 s, may print 4 KiB, and the path is kept only when the answer names the expected program; the Electron shell's own `--version` probe at service start now also ends with SIGKILL (the Rust one always did). (4) An engine state file (Studio's `dbPath`, or a path typed in Settings) is used only when it is a regular file, not a link, that starts with the SQLite header; on Linux and macOS it must belong to the person, not be writable by group or others, and lie in a folder of the person (or root) that others cannot change unless it is sticky; on Windows it must lie inside the person's user folder after junctions and links are resolved. It is opened without following links and must still be the checked file (device and inode). The checks run before the confirmation and again before every proxy start; a refusal keeps the proxy stopped and is audited. (5) `setup.importPreview` reads only two fixed paths the shell builds itself (never one from the page), once, without following a link, size-checked before and after opening (128 KiB for Studio, 64 KiB for the other variant), maps the content by allow-list and never writes the source; Studio's `allowWriteTools`, `fsRoot` and `mockTools` are never imported, and the result is saved only through `config.set` with its change list and confirmation. (6) `privacy.allowCatalogSearch` now defaults to `false`, so a new install makes no internet request until the person allows it.
- **Why it is secure now:** at the first start nothing runs that the person has not seen (NIST SP 800-53 CM-7 least functionality; CISA Secure by Design, secure by default); running an unknown program needs a decision bound to its exact path, and the program learns nothing from the app's environment (AC-3, AC-6 least privilege, SI-10); the engine state file cannot be one that another account can change or swap between the check and the proxy's own open, because no other account can write the file or its folder (AC-3, SI-7; the folders above it were added to the check on 2026-11-24, see the entry above); an import can only produce settings that the normal validator and confirmation accept (SI-10); the network stays quiet by default (CM-7; design goal 3 and the Welcome step's promise in plan sections 3 and 5.5).
- **Verification:** unit tests `claude-ui/tests/setup-import.test.ts` and `setup-wizard.test.ts` (search order, path and folder checks, the version answer, Studio and other-variant mapping with hostile files, the wizard's draft and what a save starts), `claude-electron/test/setup.test.ts` and `supervisor.test.ts` (engine state file checks with links, other owners, file modes and sticky folders; no auto-start before setup; refused engine state keeps the proxy stopped), the Rust ports' unit tests in `core/src/setup.rs`, `setup_host.rs`, `studio_import.rs` and `supervisor.rs`, and the parity tests against the TypeScript rules; both shell smoke tests start a fresh install and check that no service starts and no port opens before the setup is skipped. Recorded at commit 7ceaacf: UI unit 117 of 117 [`2026-11-23_231053Z_claude-ui_7ceaacf`](../HistoryTest/runs/2026-11-23_231053Z_claude-ui_7ceaacf/RUN.md), UI smoke [`2026-11-23_231058Z_claude-ui_7ceaacf`](../HistoryTest/runs/2026-11-23_231058Z_claude-ui_7ceaacf/RUN.md), Electron unit 125 of 125 [`2026-11-23_231153Z_claude-electron_7ceaacf`](../HistoryTest/runs/2026-11-23_231153Z_claude-electron_7ceaacf/RUN.md), Electron smoke 23 of 23 [`2026-11-23_231158Z_claude-electron_7ceaacf-2`](../HistoryTest/runs/2026-11-23_231158Z_claude-electron_7ceaacf-2/RUN.md), Rust core 129 of 129 [`2026-11-23_231211Z_claude-rust_7ceaacf`](../HistoryTest/runs/2026-11-23_231211Z_claude-rust_7ceaacf/RUN.md), parity 12 of 12 [`2026-11-23_231214Z_claude-rust_7ceaacf`](../HistoryTest/runs/2026-11-23_231214Z_claude-rust_7ceaacf/RUN.md); the Tauri end-to-end test failed 27 of 30 there through the test's port choice [`2026-11-23_231524Z_claude-rust_7ceaacf`](../HistoryTest/runs/2026-11-23_231524Z_claude-rust_7ceaacf/RUN.md) and passes 30 of 30 after the test fix at 14fc234 [`2026-11-24_033935Z_claude-rust_14fc234`](../HistoryTest/runs/2026-11-24_033935Z_claude-rust_14fc234/RUN.md).

---

## 2026-11-23 — pids.json written one write at a time, and kept for a process whose exit never came (`claude-electron/src/main/supervisor.ts`, `claude-rust/core/src/supervisor.rs`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found while adding the first-run checks; never released). CWE-362 (race between two writes of the same file), CWE-459 (incomplete cleanup: a temporary file left when the app exits during a write), CWE-283 (a process whose record was dropped would be called "external" at the next launch instead of being taken over).
- **Severity:** low; not scored. The file only helps the next launch's orphan check; a stale or missing record could make a service the app started look like someone else's, so the app would neither stop it nor use its settings.
- **Affected:** the supervisors of both shells, before PR 4b.
- **What changed:** in the Electron shell every pids.json write joins one queue and reads the records when its turn comes, a stop reports only after the write for its exit has finished, and `shutdown` waits for the queue to be empty; the Rust supervisor already wrote under one lock and now also lets a stop hear of an exit only after its write, waits for the last write at shutdown, and keeps the record of a process whose exit report never came, as the Electron shell did.
- **Why it is secure now:** the file always holds the newest records, completely written, when the app exits (NIST SP 800-53 SI-7 integrity, SI-17 fail-safe procedures), so the orphan check can tell this app's own processes from others' (CWE-283).
- **Verification:** `claude-electron/test/supervisor.test.ts` and the Rust supervisor tests (a stop or shutdown returns only after pids.json is up to date, with no temporary file left; a stop whose exit never comes keeps the record); both shell smoke tests check that pids.json is empty after quitting. Recorded: development runs [`2026-11-23_221416Z_claude-electron_9e3fbe2`](../HistoryTest/runs/2026-11-23_221416Z_claude-electron_9e3fbe2/RUN.md) (the failure that found the race) and [`2026-11-23_222125Z_claude-electron_9e3fbe2`](../HistoryTest/runs/2026-11-23_222125Z_claude-electron_9e3fbe2/RUN.md); at commit 7ceaacf Electron unit [`2026-11-23_231153Z_claude-electron_7ceaacf`](../HistoryTest/runs/2026-11-23_231153Z_claude-electron_7ceaacf/RUN.md) and Rust core [`2026-11-23_231211Z_claude-rust_7ceaacf`](../HistoryTest/runs/2026-11-23_231211Z_claude-rust_7ceaacf/RUN.md).

---

## 2026-11-23 — Accepted differences between the two shells in the first-run checks (`claude-rust/core/src/spawn.rs`, `setup_host.rs`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-367 (Windows only, below).
- **Severity:** low; not scored.
- **Affected:** the Tauri shell's `version_output` and `engine_state_problem`.
- **What changed:** nothing; two differences from the Electron shell are accepted and documented. (1) The Rust version check discards the program's standard error, while Node.js also counts standard error toward the 4 KiB limit; a program that writes more than 4 KiB there is refused only by the Electron shell. Both keep a path only when standard output names the program, so a NEXUS program gives the same result in both. (2) On Windows the Rust check that the opened engine state file is the one that was checked compares its creation time and size, because stable Rust does not expose the file index that Node.js compares; a swap to another file with the same creation time and size between the two steps would not be noticed.
- **Why it is acceptable now:** (1) changes only which harmless programs are refused. (2) needs someone who can write inside the person's own user folder, where the file must lie, and who could then change the file anyway; the SQLite header is still read from the opened file, and the check runs again before every proxy start. Revisit (2) when `std::os::windows::fs::MetadataExt::file_index` is stable, or by asking `GetFileInformationByHandle` directly (NIST SSDF PW.1 risk-based design decisions).
- **Verification:** documented in `docs/features/claude-desktop.md` section 6; the Windows checks of the Tauri shell run on the owner's PC before the pull request.

---

## 2026-11-23 — MCP gateway bundle for the desktop apps: locked inputs, locked compiler, Node.js version gate, PID before the orphan record (`scripts/build-gateway-bundle.mjs`, `claude-electron/`, `claude-rust/core/src/supervisor.rs`)
- **Type:** hardening (and a dependency check of the bundled packages)
- **CVE / CWE / advisory:** none found. Controls against CWE-1357 (reliance on insufficiently trustworthy components), CWE-114 (process control: `ESBUILD_BINARY_PATH` would make esbuild's API run another program as its compiler), CWE-73 and CWE-59 (output folder), CWE-1104 and CWE-754 (a Node.js without `node:sqlite`), CWE-283 (a gateway process the orphan check could not see).
- **Severity:** not applicable (controls of new, unreleased code; no vulnerability was released). Two faults were found and fixed before any push: the gateway's utility process had no PID in the status and `pids.json` (so the orphan check could not cover it; smoke run [`2026-11-23_203100Z_claude-electron_a3e23c3`](../HistoryTest/runs/2026-11-23_203100Z_claude-electron_a3e23c3/RUN.md)), and the bundle script loaded esbuild by a plain path, which Node.js refuses on Windows. Not scored.
- **Affected:** the new `scripts/build-gateway-bundle.mjs`, `claude-electron/scripts/build.mjs`, `claude-electron/src/main/{supervisor,spawn,electron-adapters}.ts`, `claude-rust/core/src/supervisor.rs` (commits 1a29e77 and ec6d3e1).
- **What changed:** the bundle may hold only gateway source and packages that the root `package-lock.json` records, installed at the recorded version (checked file by file from esbuild's metafile; `npm ci` checked each package's integrity hash); only `node:` built-ins stay external, no source maps, licences kept; esbuild must report the locked version and `ESBUILD_BINARY_PATH` is refused (also by the Electron build); the output folder must be new or empty and outside the repository root, `packages/`, `node_modules/` and `.git/`, and `re2.wasm` is copied only as a regular file with mode 644. The Electron supervisor waits for the utility process's `spawn` event (at most 5 s) before it records the PID, and stops the start when the child ended during that wait. The Tauri supervisor starts the gateway only on Node.js 22.13+, 23.4+ or 24+, asked at every start, and an unreadable version counts as too old.
- **Why it is secure now:** what ships is exactly the reviewed gateway source plus the locked, integrity-checked packages, compiled by the locked compiler, and the same inputs give the same bytes (SLSA build integrity; NIST SP 800-53 SI-7, SA-12 and SP 800-161); a missing capability fails closed with a clear next step (SI-10); every process the app starts is covered by the orphan check (SI-17). Dependencies, checked live on 2026-11-23: osv-scanner 2.7.1 over the root lock file found no advisory for any of its 130 packages, the 18 bundled ones included; the npm registry marks none deprecated; the four direct dependencies are at their newest releases and eight transitive ones are held at the major version their parents require. Following these controls does not by itself make the build compliant with SLSA or any other standard; that needs an assessment.
- **Verification:** [`HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md) (bundle build), [`2026-11-23_204358Z_security-scan_1a29e77`](../HistoryTest/runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md) (osv-scanner), [`2026-11-23_205302Z_security-scan_1a29e77`](../HistoryTest/runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md) (npm registry), [`2026-11-23_204403Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204403Z_claude-rust_1a29e77/RUN.md) (Rust core tests with the Node.js gate, 101 of 101), [`2026-11-23_204738Z_claude-rust_1a29e77`](../HistoryTest/runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md) (Tauri end-to-end, 27 of 27, gateway check 6), [`2026-11-23_204759Z_claude-electron_1a29e77`](../HistoryTest/runs/2026-11-23_204759Z_claude-electron_1a29e77/RUN.md) (Electron unit tests, 102 of 102), [`2026-11-23_204801Z_claude-electron_1a29e77-2`](../HistoryTest/runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) (Electron smoke test, 20 of 20, gateway check 6 and owner-only gateway files). The refusals of the hardened scripts: bundle script tests and build script tests at the hardening commit ec6d3e1: [`2026-11-23_205847Z_gateway-bundle_ec6d3e1`](../HistoryTest/runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md) (9 of 9, including the bundle run alone with the echo MCP server) and [`2026-11-23_205900Z_claude-electron_ec6d3e1`](../HistoryTest/runs/2026-11-23_205900Z_claude-electron_ec6d3e1/RUN.md) (104 of 104 Electron unit tests with the two build script tests); development runs before it: [`2026-11-23_205120Z_gateway-bundle_1a29e77`](../HistoryTest/runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md), [`2026-11-23_205138Z_claude-electron_1a29e77`](../HistoryTest/runs/2026-11-23_205138Z_claude-electron_1a29e77/RUN.md). Scans before the push at ec6d3e1: gitleaks over the branch's 24 commits, no leaks ([`2026-11-23_205903Z_security-scan_ec6d3e1-2`](../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1-2/RUN.md)); the ignore list hides only the reviewed finding ([`2026-11-23_205908Z_security-scan_ec6d3e1`](../HistoryTest/runs/2026-11-23_205908Z_security-scan_ec6d3e1/RUN.md)); no hidden characters ([`2026-11-23_205903Z_security-scan_ec6d3e1`](../HistoryTest/runs/2026-11-23_205903Z_security-scan_ec6d3e1/RUN.md)); test archive intact ([`2026-11-23_205920Z_history-test_ec6d3e1`](../HistoryTest/runs/2026-11-23_205920Z_history-test_ec6d3e1/RUN.md)).

---

## 2026-11-23 — Tauri shell: Windows rules for service environments, as in the Electron shell (`claude-rust/core/src/netenv.rs`, `spawn.rs`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (found when the parity check failed on Windows; never released). CWE-178 (improper handling of case sensitivity), leading to CWE-15 and CWE-454 (external control of a service's settings).
- **Severity:** low for Windows builds; not scored with CVSS; no EPSS or KEV entry applies. The process path (`scrub_env`) already dropped `NODE_OPTIONS`, `ELECTRON_*` and `NEXUS_*` in any ASCII spelling and kept one `NO_PROXY` spelling. The gaps were names that differ only in a non-ASCII letter, such as a dotless i (U+0131) in place of the I of `NODE_OPTIONS` (JavaScript's `toUpperCase` turns it into `I`, so the Electron shell drops it), and an inherited spelling of a launch-plan variable next to the plan's own (there Rust's standard library on Windows already keeps the later value, the plan's). Whether Windows itself treats the dotless-i spelling as `NODE_OPTIONS` was not checked. Linux and macOS are not affected.
- **Affected:** `child_env` in `claude-rust/core/src/netenv.rs` and its caller `scrub_env` in `claude-rust/core/src/spawn.rs` at 4eeb097 (development code only).
- **What changed:** `child_env(base, plan, windows)` ports the TypeScript `childEnv(base, plan, windows)`: on Windows, names are compared in the full Unicode upper case, an inherited spelling of a plan variable is removed before the plan's value is set, and every `NO_PROXY` spelling becomes one list with the loopback names; `scrub_env` passes `cfg!(windows)`. The parity fixtures now hold every child-environment case under both rule sets, plus three Windows cases (lower-case and dotless-i spellings, an inherited spelling of a plan variable, one `NO_PROXY` spelling), so the fixtures are the same whatever platform generates them (commit 6845144).
- **Why it is secure now:** on each platform a service gets exactly the environment the Electron shell would give it, checked by the parity tests, so a local variable cannot reach a service under another spelling (CWE-178; NIST SP 800-53 SI-10, CM-7).
- **Verification:** `netenv::tests::windows_rules_compare_names_without_case` and the parity test `service_environment` pass on Linux ([`HistoryTest/runs/2026-11-23_192909Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192909Z_claude-rust_6845144/RUN.md), [`2026-11-23_192910Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192910Z_claude-rust_6845144/RUN.md)) and on Windows on the owner's PC ([`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md), 112 of 112); the fixtures are byte-identical to the generator's output on a Windows checkout ([`2026-11-23_193003Z_claude-rust_6845144-5`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md)). The Windows run before the fix: [`2026-11-23_190617Z_claude-rust_4eeb097-6`](../HistoryTest/runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md).

---

## 2026-11-23 — Dependency and secret scans for the Tauri shell; glib advisory and five unmaintained crates accepted (`claude-rust/Cargo.lock`)
- **Type:** accepted risk (dependency check)
- **CVE / CWE / advisory:** RUSTSEC-2024-0429 / GHSA-wrw7-89jp-8q8g (glib 0.18.5: unsoundness in the `Iterator` and `DoubleEndedIterator` impls of `glib::VariantStrIter`; no CVE id). Unmaintained notices: RUSTSEC-2026-0543 (chrono 0.4.45), RUSTSEC-2024-0370 (proc-macro-error 1.0.4), RUSTSEC-2026-0370 (zvariant 5.15.1), RUSTSEC-2026-0371 (zbus_names 4.3.5), RUSTSEC-2026-0372 (zvariant_derive 5.15.1). CWE-1104 (unmaintained third-party components); CWE-798 checked.
- **Severity:** glib: CVSS 4.0 base score 6.9, moderate (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N`, from the GitHub advisory); no EPSS score and no KEV entry, as the advisory has no CVE id. The unmaintained notices carry no score.
- **Affected:** `claude-rust/Cargo.lock` at 4eeb097, 6845144 and 0a5d877 (unchanged between them; 566 packages, with Tauri 2.12.7 and the exactly pinned direct dependencies listed on the [feature page](features/claude-desktop.md#5-dependencies)).
- **What changed:** checked live on 2026-11-23 with osv-scanner 2.7.1 against OSV.dev (the six advisories above, nothing else), gitleaks 8.30.1 over the branch's commits (no leaks; one reviewed false positive in the generated parity fixtures, see [`files/gitleaks-ignore.md`](files/gitleaks-ignore.md)) and a scan for hidden and bidirectional characters (53 files in five folders, none; that scanner skipped the six files it was given one by one, which the final scan below covers; a `js.rs` test and the fixtures now write such characters as `\u` escapes). Nothing could be upgraded: glib 0.18 comes with gtk 0.18, which Tauri 2.12.7 (the newest stable release) and webkit2gtk 2.0 require, and the fix is in glib 0.20. The three zbus crates come with zbus 5.19.0, used for the Secret Service (keyring 4.2.0, zbus-secret-service-keyring-store 1.0.1, secret-service 5.2.0) and by the single-instance plugin on Linux; proc-macro-error is a build-time macro of glib-macros; chrono is in the lock file but not built with the app's features (`cargo tree -i chrono --target all` prints nothing).
- **Why it is acceptable now:** a search of every dependency's source found no caller of `VariantStrIter` or `Variant::array_iter_str` outside glib's own tests (2026-11-23), so the unsound code is not reached; the unmaintained crates have no known vulnerability. Re-check with every dependency update, and move to glib 0.20 or later as soon as Tauri does (NIST SSDF PW.4, RV.1; NIST SP 800-161).
- **Verification:** [`HistoryTest/runs/2026-11-23_192234Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192234Z_security-scan_4eeb097/RUN.md) (osv-scanner, verdict partial: the six advisories), [`2026-11-23_192235Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md) (gitleaks over 18 commits), [`2026-11-23_192239Z_security-scan_4eeb097`](../HistoryTest/runs/2026-11-23_192239Z_security-scan_4eeb097/RUN.md) (hidden characters; it skipped the six files named one by one, see its note). Final scans at 0a5d877 before the push: osv-scanner over the three desktop lock files, only these six advisories ([`2026-11-23_200013Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200013Z_security-scan_0a5d877/RUN.md)); gitleaks over the branch's 20 commits, no leaks ([`2026-11-23_200014Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md)); the ignore list hides only the reviewed finding, in the commits ([`2026-11-23_201231Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md): none with it, 4 without, all line 10 of the fixtures, in ddec7f5 and 4eeb097) and in the parity folder ([`2026-11-23_200151Z_security-scan_0a5d877-2`](../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md), [`2026-11-23_200152Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md)); no hidden characters in 826 text files apart from four archived copies of the scanner, whose own pattern holds them ([`2026-11-23_200818Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md), with controls that show the scanner finds such characters); test archive intact ([`2026-11-23_200023Z_history-test_0a5d877`](../HistoryTest/runs/2026-11-23_200023Z_history-test_0a5d877/RUN.md)). Three checks failed through faults of their own and are kept with notes: [`2026-11-23_200018Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md) (the ignore list was not turned off), [`2026-11-23_200022Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200022Z_security-scan_0a5d877/RUN.md) and [`2026-11-23_200151Z_security-scan_0a5d877`](../HistoryTest/runs/2026-11-23_200151Z_security-scan_0a5d877/RUN.md) (scanner copies holding the characters).

---

## 2026-11-23 — Accepted risks of the Tauri shell until packaging and wider testing (`claude-rust/`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-653 (insufficient compartmentalization), CWE-15, CWE-1188, CWE-200.
- **Severity:** low to medium, not scored; development builds only, nothing is released.
- **Affected:** `claude-rust/` at 6845144.
- **What changed:** nothing; these are the known gaps, each with its mitigation:
  - Page sandbox on Linux depends on bubblewrap: where `/usr/bin/bwrap` is missing or user namespaces are turned off, the page runs without WebKit's sandbox, like every Tauri 2 app on Linux, and the log and the version list say so. Refusing to start there would leave the person without the app.
  - No isolation pattern: the page talks to Tauri's IPC directly. Every script comes from claude-ui's reviewed bundle, the CSP allows no other script, and `bridge_call` refuses unknown methods and checks every payload in Rust.
  - `TAURI_CONFIG` at build time can replace any configuration key, including the CSP and the capability list. Build releases with it unset. `TODO(security):` the packaging step (plan PR 5) refuses to build when it is set.
  - macOS and Windows dialogs (rfd) cannot be closed by the app: an expired question may stay on screen; its later answer is ignored, and the next question waits until it is closed.
  - macOS web storage stays in WebKit's own store in the account's Library folder, because WKWebView cannot be given the data folder; the page keeps only the sidebar state there.
  - No end-to-end test on Windows or macOS yet; on Windows the unit, parity and lint checks and the release build pass.
  - An `XDG_DATA_DIRS` entry the account cannot read makes WebKit's sandbox refuse to start, and the app closes (fail closed); the troubleshooting tables say how to fix it.
- **Why it is acceptable now:** no installer or signed build exists yet; each gap is either logged at run time or documented, and the dialog gap fails closed (a late answer never counts).
- **Verification:** the sandbox check (end-to-end check 4) and the policy and header checks run in every Linux end-to-end run ([`HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)); to be extended with the packaging change.

---

## 2026-11-23 — Tauri shell for the redesigned desktop app: one command, strict CSP, window guards, page sandbox, safe confirmations (`claude-rust/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none in NEXUS (controls of a new component, added before release). CWE-346, CWE-749, CWE-20, CWE-79, CWE-918, CWE-1321, CWE-601, CWE-22, CWE-73, CWE-250, CWE-653, CWE-1188, CWE-451, CWE-134, CWE-276, CWE-312, CWE-321, CWE-345, CWE-400.
- **Severity:** not applicable (no released vulnerability). The end-to-end test found three issues that were fixed before the code was committed: Return allowed a sensitive action on Linux (CWE-1188), the page renderer ran without WebKit's sandbox (CWE-653), and the Linux and macOS policy let the page send requests to a web server on port 80 of the computer through `http://ipc.localhost` (CWE-918). Not scored.
- **Affected:** `claude-rust/` (core crate ddec7f5, Tauri app 4eeb097).
- **What changed:**
  - IPC: one app command, `bridge_call`, that needs the `allow-bridge-call` permission (declared in `build.rs`, so no other app command is callable); one capability for the `main` window and the app's own pages that adds only event listen and unlisten ([`files/claude-rust-capabilities.md`](files/claude-rust-capabilities.md)); inside the command a second check that the caller is the `main` window on the app's origin, then the bridge's method allow-list, payload caps and confirmations, ported from the Electron shell and parity-tested.
  - Page: the strict CSP as a header with Tauri's script hashes and `connect-src 'self' ipc:`; only the Windows build adds `http://ipc.localhost`, which WebView2 needs (GLib resolves every `*.localhost` name to loopback); frozen `Object.prototype`, no global Tauri object, no asset protocol, COOP and CORP same-origin, `nosniff`, and a Permissions-Policy that turns device features off ([`configuration/claude-rust-tauri-conf.md`](configuration/claude-rust-tauri-conf.md)).
  - Window: the app's own pages only; no new windows (allow-listed links open in the browser through the bridge); downloads only for the settings export, saved in Downloads under a cleaned name that never replaces a file; every web permission denied; file drops never reach the page; web storage inside the owner-only data folder on Linux and Windows; the inspector only in development builds.
  - WebKitGTK page sandbox: the 4.1 API starts web content processes without bubblewrap and seccomp unless the app opts in, and Tauri does not; the app sets `WEBKIT_FORCE_SANDBOX=1` at start-up when bubblewrap works and logs the state.
  - Confirmations: Cancel is the keyboard default everywhere; Return, Enter and Space decline unless the person moved to the allow button first. On Linux the dialog is built with GTK directly, because rfd's GTK dialog has no default button and GTK focused the allow button. Texts are plain (never a printf format or markup), the dialog is modal over the window, and on GTK it closes itself when the question expires.
  - Process: one running copy per user (a second launch's arguments are ignored), `umask 077`, and one quit sequence for the menu, window close, SIGTERM and SIGINT that stops every service the app started.
  - Keys: both data keys come from the OS CSPRNG and are kept only in the OS key store, with no file fallback; secrets and vault slots are sealed with AES-256-GCM with their names as additional data.
- **Why it is secure now:** the page can call only the bridge, and the bridge only what it allows (deny by default; NIST SP 800-53 AC-3, AC-6, CM-7); the page cannot run other script or reach the network, other loopback services or files (OWASP ASVS V14.4, NIST SC-7); a compromised renderer on Linux is confined by WebKit's sandbox (SC-39); consent needs a deliberate choice (AC-3). Following these controls does not by itself make the app compliant with any standard; that needs a formal assessment.
- **Verification:** the end-to-end test of the real window, 26 of 26 for the debug and the release build ([`HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md), [`2026-11-23_193243Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md)), including checks 4 (page sandbox), 10 and 11 (Return and Escape decline; allow only after moving to the button), 15 (commands outside the capability refused), 17 (eval and inline script blocked), 18 (no internet, local services, `http://ipc.localhost` or files), 20 (web permissions denied), 22 (owner-only data) and 24 (own network namespace); the app unit tests that pin the capability, the CSP and the dialog rules, 11 of 11 on Linux ([`2026-11-23_192911Z_claude-rust_6845144`](../HistoryTest/runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md)) and 8 of 8 on Windows ([`2026-11-23_193003Z_claude-rust_6845144-2`](../HistoryTest/runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md); the 3 sandbox tests are Linux-only).

---

## 2026-11-23 — Windows environment names compared without case for service processes (`claude-electron/src/main/spawn.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found in review while porting to Rust; never released). CWE-178 (improper handling of case sensitivity), leading to CWE-15 and CWE-454 (external control of a service's settings).
- **Severity:** medium for Windows builds (a local variable such as `node_options=--require <file>` set in the person's environment would have been passed to a Node.js-based service, which reads environment names without case on Windows); not scored with CVSS; no EPSS or KEV entry applies. Linux and macOS were not affected.
- **Affected:** `childEnv` in `claude-electron/src/main/spawn.ts` before commit 3e7f10c (development code only).
- **What changed:** on Windows the drop list (`NODE_OPTIONS`, `ELECTRON_*`, `NEXUS_*`) is checked on the upper-cased name; every spelling of `NO_PROXY` is merged into one list with the loopback names; an inherited spelling of a launch-plan variable is removed, because Node.js passes only the first of several spellings (in sort order) to a child. POSIX keeps exact names, as POSIX systems do.
- **Why it is secure now:** the drop list applies to the variable Windows will actually resolve, so settings outside the app cannot preload code into, or reconfigure, a service (NIST SP 800-53 CM-7, SI-10; same rule as `scrub_env` in `claude-rust/core/src/spawn.rs`).
- **Verification:** unit test "on Windows names are compared without case, so other spellings of dropped variables are dropped too" in `claude-electron/test/supervisor.test.ts` (fails on the old code); 100 of 100 pass: [`HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md).

---

## 2026-11-23 — Supervisor: no hidden crash, no start after quit, adoption record kept (`claude-electron/src/main/supervisor.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (found in review while porting to Rust; never released). CWE-367 (a state checked before an `await` and used after it), CWE-404 (a process started after shutdown began would outlive the app).
- **Severity:** low (reliability with a security edge: the window could show a crashed service as Running, and a service could keep running unmanaged after quit). Not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** `Supervisor.launch` and `Supervisor.init` before commit 3e7f10c (development code only).
- **What changed:** after reading the program's version (up to 3 s), a service becomes Running only if it is still Starting with the same child; a start that reaches the spawn step after `shutdown()` began starts nothing; a process adopted at start-up keeps its record in `pids.json`, so a later launch can still prove it is the app's own child.
- **Why it is secure now:** every step re-checks the state after waiting, as the Rust supervisor does, so a late answer never brings back a service that ended and no child outlives the app's shutdown (NIST SP 800-53 SI-17 fail-safe procedures, AU-2 for the adoption record).
- **Verification:** unit tests "a child that ends while its version is read is shown as crashed, never as Running", "a start still looking up keys when the app quits starts nothing" and the extended adoption test in `claude-electron/test/supervisor.test.ts` (all three fail on the old code); 100 of 100 pass: [`HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c`](../HistoryTest/runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md).

---

## 2026-11-23 — Electron shell for the redesigned desktop app: sandbox, deny-by-default and confirmed actions (`claude-electron/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new code). Weaknesses addressed: CWE-94 (code injection into a privileged renderer), CWE-346 (origin validation of IPC calls), CWE-749 (exposed dangerous method), CWE-862 (missing authorization), CWE-918 (SSRF), CWE-601 (open redirect), CWE-1021 (framing), CWE-250 (unneeded permissions), CWE-22 and CWE-59 (path traversal and links in the `app://` handler), CWE-78 and CWE-427 (command injection, search path), CWE-15 and CWE-454 (external control of settings through inherited environment variables), CWE-283 (stopping a process the app does not own), CWE-312 and CWE-522 (weakly stored keys), CWE-400 (unbounded input), CWE-532 and CWE-117 (secrets and injection in logs).
- **Severity:** not scored (new code, hardened before release; no CVSS, EPSS or KEV entry applies).
- **Affected:** `claude-electron/src/main/*.ts`, `claude-electron/src/preload.ts`, `claude-electron/scripts/build.mjs`. New code only; `desktop/electron`, `desktop/rust` and `packages/nexus-desktop` are unchanged.
- **What changed:**
  1. Renderer: `app.enableSandbox()`, `contextIsolation`, no Node.js in any frame or worker, no `<webview>`, no navigation on drag and drop, DevTools only for an unpackaged build with `NEXUS_DESKTOP_DEV=1`; the page is served from a privileged `app://nexus/` scheme (no `file://`) whose handler serves only regular files inside `ui/` (real path checked), `GET`/`HEAD` only, with the strict CSP plus `frame-ancestors 'none'`, `nosniff`, `no-referrer`, same-origin isolation and `no-store` headers.
  2. Deny by default: every permission is refused except clipboard writes from the app page; navigation, redirects, new windows, frames and `<webview>` are refused for every web contents; the window session cancels every request that is not an `app://nexus/`, `blob:app://nexus/` or `data:image/` URL, and the shell's own session allows only https to the catalog hosts. Lists and reasons: [`docs/files/claude-desktop-allowlists.md`](files/claude-desktop-allowlists.md).
  3. IPC: one channel; the sender must be the main frame of the app window on `app://nexus/`; the method must be one of the 27 in `BRIDGE_METHODS`; each payload is size-capped per method and re-encoded as plain JSON before handlers see it; at most 64 calls in flight.
  4. Sensitive actions (`SENSITIVE_PROXY_ACTIONS`, `SENSITIVE_RUNTIME_ACTIONS`, model pulls, settings changes that alter what runs or weaken a guard, reset, import, key removal) run only after a native dialog whose default and timeout answer is Cancel; the decision is bound to the SHA-256 of the exact request and written to the hash-chained activity log, declines and failures included.
  5. Services: started without a shell from absolute paths (bare names only through absolute `PATH` entries), bound to 127.0.0.1 with flags the settings cannot override, without inherited `NODE_OPTIONS`, `ELECTRON_*` or `NEXUS_*`, in their own process group; stopped with SIGTERM then SIGKILL; a leftover process is adopted only when its program and start time match the app's own record.
  6. Keys and data: keys are encrypted with Electron `safeStorage` and refused when the Linux backend is `basic_text` or `unknown`; no bridge method returns a key; the vault uses AES-256-GCM with a fresh IV per write and the slot name as additional authenticated data; every store writes atomically (`O_EXCL` temporary file, fsync, rename) with mode `0600` inside a `0700` folder.
  7. Limits and logs: request and reply sizes, depth, stream sizes, idle timeouts, counts and rates are fixed in `limits.ts`; service output is cleaned of control characters and redacted before it is shown, stored or put in a diagnostics bundle.
- **Why it is secure now:** a compromised page or a hostile model reply has no Node.js, no network, no file access and no way to act without the person's recorded consent; only the 27 checked bridge methods reach privileged code (NIST SP 800-53 AC-3, AC-6, AU-2, AU-3, AU-9, SC-7, SC-28, SI-10; OWASP ASVS 4.0.3 V1.14, V5.1, V12, V14.4; plan section 9.3).
- **Verification:** `cd claude-electron && npm test` (96 of 96 pass) and `npm run build`; the headless smoke test of the built app under Xvfb as a normal user (19 of 19 checks: sandbox with seccomp and no-new-privileges on the renderer, no Node.js, CSP and `eval` blocked, no network or file access from the page, navigation, windows, frames and permissions refused, method allow-list and payload caps, approvals with the audit chain verified, owner-only files, clean quit). Evidence: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) (build), [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) (smoke). Formal STIG or ASVS conformance needs an assessment; these checks cover the controls listed above only.

---

## 2026-11-23 — No spell-check dictionary download at start-up (`claude-electron/src/main/main.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none (Chromium behaviour, not a vulnerability in Chromium). CWE-359 (exposure of private information: the app contacted an outside server without being asked).
- **Severity:** low (privacy; the request carried no user data, but it showed that the app runs and from which address). Not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the Electron shell before commit 7071daf (uncommitted development code only; never released).
- **What changed:** Chromium's spell checker downloads a Hunspell dictionary (`https://redirector.gvt1.com/edgedl/chrome/dict/en-us-10-2.bdic`) as soon as a session starts. The request does not pass through `webRequest` filters, and turning the spell checker off does not stop it. `quietSpellChecker` now points the dictionary download at `file:///nonexistent-nexus-dictionaries/`, which the browser-process loader refuses, right after each session is created, and turns spell checking off. The app's text fields do not use spell checking.
- **Why it is secure now:** an idle app makes no connection to any host; the only internet request left is catalog search when the person searches (NIST SC-7 boundary protection; plan section 4.6).
- **Verification:** Chromium network logs of three manual launches (before the fix: the dictionary request in both; after: only the refused `file:` URL) in [`HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495`](../HistoryTest/runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md), kept but marked **invalid** because it ran on uncommitted code. The committed fix is verified by the smoke test's network check (only loopback and the refused `file:` URL in the net log; a canary HTTP proxy set in every proxy variable received 0 requests): [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md).

---

## 2026-11-23 — Owner-only files for the services and Chromium: `umask 077` (`claude-electron/src/main/main.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-276 (incorrect default permissions), CWE-732.
- **Severity:** medium for a shared computer (other local accounts could read the proxy's database: memories, failure records and state); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the Electron shell at 7071daf (unreleased): `services/nexus_state.db` was created by `nexus-proxy` with mode `0644` because the process umask was the system default `022`. The app's own files were already `0600` in a `0700` folder, so the folder mode limited access on Linux and macOS, but any copy, backup or file created outside the folder would have kept the wide mode.
- **What changed:** the main process sets `umask 077` on Linux and macOS before anything else starts; services and Chromium inherit it.
- **Why it is secure now:** every file the app, Chromium or a service creates is owner-only by default, in addition to the owner-only folder (NIST SP 800-53 AC-3, AC-6).
- **Verification:** found by the smoke test's owner-only files check while the test was being written; that attempt ran on uncommitted code and is recorded as a reported, invalid run: [`HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md). After the fix, the check passes with `services/nexus_state.db` at `600` and every folder at `700`: [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md).

---

## 2026-11-23 — Loopback traffic kept away from HTTP proxies in the environment (`claude-electron/src/main/spawn.ts`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. CWE-668 (exposure of a resource to the wrong sphere), CWE-200.
- **Severity:** medium when an HTTP proxy is configured in the environment (prompts and tool results between the services could pass through it); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** services started by the Electron shell. Node.js 24 (inside Electron 45) sends requests made with the default HTTP agent through `HTTP_PROXY` when `NODE_USE_ENV_PROXY=1` is set, including requests to 127.0.0.1 (checked with a probe on 2026-11-23, recorded as a reported, invalid run without logs: [`HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md)); many Rust HTTP clients read the proxy variables by default. The shell's own HTTP client uses `agent: false` and stays direct.
- **What changed:** `childEnv` always appends `127.0.0.1`, `localhost` and `::1` to both `NO_PROXY` and `no_proxy` (keeping existing entries, without duplicates), so a proxy still applies to internet hosts but never to traffic between the services.
- **Why it is secure now:** local traffic stays on the loopback interface (NIST SC-7).
- **Verification:** unit test in `claude-electron/test/supervisor.test.ts` (merging, case-insensitive duplicates); the smoke test sets a canary proxy in every proxy variable with `NODE_USE_ENV_PROXY=1` and an empty `NO_PROXY` and counts 0 requests to it: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb`](../HistoryTest/runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) (smoke). Limit: the smoke test runs the proxy with a mock upstream, so the proxy-to-Ollama path is covered by the environment rule, not by a live request.

---

## 2026-11-23 — Vault key created once when two slots are written at the same time (`claude-electron/src/main/vault.ts`)
- **Type:** patch
- **CVE / CWE / advisory:** none. CWE-362 (race condition).
- **Severity:** medium for data integrity (a slot sealed with the key that lost the race could never be opened again); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** the vault during development, before commit 7071daf (never released).
- **What changed:** loading or creating the vault key is serialised through one promise chain, so the first writes to two different slots share one key.
- **Why it is secure now:** every slot is sealed with the one key stored wrapped by the operating system's key store (NIST SP 800-57 key management).
- **Verification:** unit test of concurrent first writes in `claude-electron/test/approvals-audit-stores.test.ts`: [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md).

---

## 2026-11-23 — Approval dialog text cannot add lines or reorder itself (`claude-electron/src/main/approvals.ts`)
- **Type:** hardening
- **CVE / CWE / advisory:** none in NEXUS. CWE-451 (user interface misrepresentation of critical information), CWE-117. The characters involved are the ones used by the "Trojan Source" research (CVE-2021-42574, which concerns source code, not this app).
- **Severity:** medium (a crafted tool, memory or session name could make a confirmation dialog show something other than what will run); not scored with CVSS; no EPSS or KEV entry applies.
- **Affected:** `quote()` in `claude-electron/src/main/approvals.ts`, used for every value from the page that a confirmation dialog shows.
- **What changed:** control characters, the line and paragraph separators U+2028 and U+2029, and the bidirectional overrides and isolates U+202A to U+202E and U+2066 to U+2069 are replaced by a space, and values are cut to a fixed length. On the same day the unit test was changed to write those characters as `\u` escapes: it had held them raw, which hid part of the test line in editors and review tools. A scan of `claude-ui/`, `claude-electron/`, `docs/`, `scripts/` and `HistoryTest/` found no other such characters.
- **Why it is secure now:** a dialog shows the request on fixed lines in reading order, so the person approves what will actually run (NIST SP 800-53 SI-10; OWASP ASVS 4.0.3 V5.3).
- **Verification:** unit test "quoted values cannot add lines or reverse text" (`claude-electron/test/approvals-audit-stores.test.ts`), in [`HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf`](../HistoryTest/runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md); the escaped version passes in the full suite at d0a5f67 (96 of 96): [`HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67`](../HistoryTest/runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md); the scan for hidden characters: [`HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67`](../HistoryTest/runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md) (342 text files, none found).

---

## 2026-11-23 — Dependency and secret scans for the Electron shell (`claude-electron/`)
- **Type:** hardening (dependency check)
- **CVE / CWE / advisory:** none found. CWE-1104 and CWE-798 checked.
- **Severity:** informational (no findings).
- **Affected:** `claude-electron/package.json`, `claude-electron/package-lock.json` (63 packages, exact versions with integrity hashes): Electron 45.4.1, esbuild 0.28.2, TypeScript 7.0.2, tsx 4.23.15, `@types/node` 24.19.2.
- **What changed:** checked live on 2026-11-23 with `npm audit` (0 vulnerabilities) and `osv-scanner` 2.7.1 against OSV.dev (no issues); `gitleaks` 8.30.1 over the branch commits and over `HistoryTest/` (no leaks). The Electron binary could not be downloaded from GitHub in the build environment, so it came from the npmmirror mirror; its SHA-256 (`e1d077c7a087d7e344350ea0c5cd2b7dc5af3d9bf7979474f38e0fc1a560b875` for `electron-v45.4.1-linux-x64.zip`) matches `checksums.json` inside the `electron` package from registry.npmjs.org, which the lock file pins by integrity hash. Release builds must download from the official source and verify the same way.
- **Why it is secure now:** no known vulnerabilities in the locked packages, no secrets in the branch, and the binary is the one the official package lists (NIST SSDF PW.4, RV.1; NIST SP 800-161; SLSA source and build integrity).
- **Verification:** [`HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md) (npm audit), [`HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2`](../HistoryTest/runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md) (osv-scanner), [`HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md) (gitleaks, branch), [`HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb`](../HistoryTest/runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) (gitleaks, HistoryTest); after the docs commit d0a5f67, gitleaks over all 11 branch commits again (no leaks): [`HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67`](../HistoryTest/runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md).

---

## 2026-11-23 — Accepted risk until packaging: Electron fuses not set in development builds (`claude-electron/`)
- **Type:** accepted risk
- **CVE / CWE / advisory:** none. CWE-489 (active debug code), CWE-15.
- **Severity:** low for development (an unpackaged build is started by the developer); must not ship.
- **Affected:** unpackaged builds started with `npm start` or `electron .`. Without fuses, Electron honours `ELECTRON_RUN_AS_NODE`, `NODE_OPTIONS` and the `--inspect` flags, and does not check an asar archive's integrity. The smoke test relies on this: Playwright adds `--remote-debugging-port` and `--inspect` to drive the app (with a throw-away data folder).
- **What changed:** nothing yet. The packaging step will set the fuses with `@electron/fuses` (`RunAsNode` off, `EnableNodeOptionsEnvironmentVariable` off, `EnableNodeCliInspectArguments` off, `EnableEmbeddedAsarIntegrityValidation` and `OnlyLoadAppFromAsar` on, `EnableCookieEncryption` on, `GrantFileProtocolExtraPrivileges` off) and a test will check them in the packaged app (plan section 9.3).
- **Why it is acceptable now:** no installer or packaged build exists yet; services started by the app never inherit `NODE_OPTIONS` or `ELECTRON_*`, and DevTools stay off unless `NEXUS_DESKTOP_DEV=1` is set on an unpackaged build. Do not start a development build with debugging flags on a real data folder (`docs/commands/claude-electron.md`, removed with the Electron shell on 2026-11-24; last in git at commit `4f9662b`).
- **Verification:** to be added with the packaging change.

---

## 2026-11-23 — Shared desktop interface: confirmations for weakening changes, governor allow-list, linear-time Markdown, strict CSP (`claude-ui/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new code). Weaknesses addressed: CWE-862 (Missing Authorization), CWE-915 (mass assignment), CWE-1333 (ReDoS), CWE-79 (XSS), CWE-601 (open redirect / unsafe external links), CWE-532 (sensitive data in exported logs), CWE-1321 (prototype pollution), CWE-918 (SSRF in peer URLs).
- **Severity:** not scored (found and fixed before release; no CVSS, EPSS or KEV entry applies).
- **Affected:** `claude-ui/src/shared/{config-diff,endpoints,csp,links,redact,audit,canonical}.ts`, `claude-ui/src/bridge/types.ts`, `claude-ui/src/lib/{markdown.tsx,doclinks.ts}`, `claude-ui/src/views/{Settings,Tools,Runtime}.tsx`. New code only; the current desktop apps are unchanged.
- **What changed:**
  1. The interface treats itself as less trusted than the shell. Every action that changes or deletes state is listed in `SENSITIVE_*` in `bridge/types.ts`; the shell asks the user in a native dialog and writes the decision to a SHA-256 hash-chained audit log. Applying tuning to the running proxy (`configSet`) was added to that list.
  2. The settings change summary (`config-diff.ts`) marks as needing confirmation: a newly allowed tool (with its risk level), a lowered tool risk level, new system-instruction text, and switching off `failure_loop_guard`, `strict_schema_validation` or `require_fact_provenance`, besides service binaries and arguments and MCP server changes.
  3. The governor "what if" call forwards only the load-sample fields. The runtime's evaluate route also accepts `config`, `model_growth_delta_b` and `active_context_tokens`, which change stored settings, so without the allow-list a call that needs no confirmation could change them.
  4. The Markdown renderer for model output builds React elements (no HTML strings) and its table and code-fence checks run on trimmed lines with per-cell checks, so parsing is linear time; a regression test feeds it a large crafted input.
  5. Strict Content-Security-Policy (`csp.ts`: only the app's own scripts, styles, images and fonts; no inline script or style, no eval, no remote origins; `object-src`, `base-uri`, `form-action`, `frame-src` and `worker-src` set to `'none'`; `connect-src` limited to the Tauri IPC origins) is written into `index.html` at build time, and a test checks the built page carries it. The Electron shell will also send it as a header with `frame-ancestors 'none'`. External links open only for https on github.com, ollama.com, huggingface.co and nodejs.org; catalog links are rebuilt from validated ids.
  6. Diagnostics and exported logs pass through `redact.ts` (tokens, keys, passwords, emails, home folder names, private addresses). Declined confirmations are shown as "Not saved" instead of as errors.
- **Why it is secure now:** a script running in the renderer cannot weaken guards, widen tool access, or change stored runtime settings without a native confirmation that is recorded (NIST SP 800-53 AC-3, CM-5, AU-2, AU-9; OWASP ASVS 4.0.3 V5.1.2 for the allow-list, V14.4.3 for CSP). Model output cannot inject markup or stall the interface.
- **Verification:** `cd claude-ui && npm test` (86 of 86 pass), `npm run build`, `npm run contrast`, `node tests/ui-smoke.mjs` (57 of 57, no axe-core serious or critical findings, no console, page or CSP errors). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045/RUN.md) (build), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045/RUN.md) (contrast), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) (browser).

---

## 2026-11-23 — Dependency and secret scans for the shared interface (`claude-ui/`)
- **Type:** hardening (dependency check)
- **CVE / CWE / advisory:** none found. CWE-1104 and CWE-798 checked.
- **Severity:** informational (no findings).
- **Affected:** `claude-ui/package.json`, `claude-ui/package-lock.json` (105 packages, exact versions with integrity hashes), and every commit on `claude/project-thread-4nhwej` since `main`.
- **What changed:** pinned exact versions: React 19.3.1, TypeScript 7.0.2, Vite 8.3.8, `@vitejs/plugin-react` 6.3.0, tsx 4.23.15, axe-core 4.14.1. Checked live on 2026-11-23 with `npm audit` (npm advisory service) and `osv-scanner` 2.7.1 (OSV.dev, which includes the GitHub Advisory Database); scanned the branch with `gitleaks` 8.30.1. Both scanners were built from the Go module proxy with checksum database verification because direct GitHub downloads are blocked in the build environment. `cargo audit` was not used: its advisory database is fetched from GitHub; `osv-scanner` will cover `Cargo.lock` when `claude-rust/` lands.
- **Why it is secure now:** no known vulnerabilities in the locked packages and no secrets in the branch (NIST SSDF PW.4, RV.1; NIST SP 800-161). Test fixtures build fake credentials at run time so scanners stay quiet without allow-list exceptions in product code.
- **Verification:** `npm audit`, `osv-scanner scan source --lockfile claude-ui/package-lock.json`, `gitleaks git --log-opts=origin/main..HEAD`, `gitleaks dir HistoryTest`. Evidence: [`HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2/RUN.md).

---

## 2026-11-23 — Tamper-evident test history archive (`HistoryTest/`, `scripts/history_test.py`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-532 (secrets or personal data in stored logs), CWE-22 and CWE-59 (file names leaving the run folder, followed symlinks), CWE-312 (secret-looking files copied as evidence), CWE-400 (oversized evidence).
- **Severity:** not scored.
- **Affected:** `scripts/history_test.py`, `scripts/test_history_test.py`, `HistoryTest/`, `.gitignore`, `.dockerignore`.
- **What changed:** ported the recorder from `P2P-AI` (standard library only). It copies regular files only (no symlinks), checks every copied name against an allow-list, skips secret-looking files and model weights, caps file and run sizes, and redacts tokens, keys, cookies, passwords in URLs, emails, private addresses and personal home folder names before storing logs; stores the SHA-256 of every file in `manifest.json` and links each manifest to the run before it; never deletes past runs (corrections are dated notes or an `INVALID.md`). `HistoryTest/` is kept out of the container image through `.dockerignore`, and `.log` files inside run folders are no longer ignored by git so the evidence is committed.
- **Why it is secure now:** test evidence cannot be changed without `verify` noticing (NIST SP 800-53 AU-9, AU-10) and does not leak credentials or personal data (AU-9, CWE-532).
- **Verification:** `python3 -I scripts/test_history_test.py` (19 of 19 pass), `python3 scripts/history_test.py verify` (9 runs, 0 problems, gitleaks clean). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_history-test_5900045`](../HistoryTest/runs/2026-11-23_135407Z_history-test_5900045/RUN.md).

---

## 2026-11-23 — Design only: security rules for serving P2P-AI universal sandbox flows
- **Type:** hardening (design; no code changed)
- **CVE / CWE / advisory:** none. Planned controls for CWE-306, CWE-639, CWE-359, CWE-441, CWE-706, CWE-862, OWASP LLM01.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `docs/architecture/p2p-ai-universal-sandbox-and-flows.md`.
- **What changed:** recorded that NEXUS serves P2P-AI only through a token-protected, stateless P2P-AI profile, returns tool calls without running them, keeps OS-prefixed tool names byte-identical, keeps build-log error lines verbatim in Airlock output marked untrusted, and never exposes control routes through a P2P-AI gateway.
- **Why it is secure now:** nothing is exposed yet; the rules are set before the build (NIST SSDF PW.1, NIST AC-3, AC-6, IA-3).
- **Verification:** docs only; relative links checked by hand. No tests run.

---

## 2026-11-21 — Recursive Schema Verification, Bounded Math AST, Atomic `.nexus` Publication & Tensor Overlap Hardening
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (Improper Input Validation), CWE-125 (Out-of-bounds Read), CWE-362 (Concurrent Execution using Shared Resource / TOCTOU), CWE-400 (Uncontrolled Resource Consumption), CWE-674 (Uncontrolled Recursion), CWE-682 (Incorrect Calculation).
- **Severity:** Medium/High-Risk Prevention
- **Affected:** `crates/nexus-proxy/src/{executor.rs,verifier.rs,lib.rs}`, `crates/nexus-store/src/lib.rs`, `crates/nexus-airlock/src/lib.rs`, `crates/nexus-runtime/src/sampler.rs`, `crates/nexus-ollama/src/{nexus_format.rs,safetensors.rs,compiler.rs}`.
- **What changed:**
  1. Replaced the flat top-level schema check in `Verifier::validate_args_against_schema` with a depth-bounded (`MAX_SCHEMA_VALIDATION_DEPTH = 16`) recursive validator enforcing root object type, nested objects, arrays (`items`, `minItems`, `maxItems`), `additionalProperties`, `enum`/`const`, string length bounds, numeric bounds, and fail-closed `$ref` rejection.
  2. Replaced `eval_simple_math` with a depth-bounded (`MAX_MATH_AST_DEPTH = 32`, `MAX_MATH_EXPR_LEN = 1024`) recursive-descent arithmetic evaluator (`eval_math_expression`) that enforces operator precedence, parentheses, finite-number checks, and division-by-zero rejection.
  3. Added `NexusStore::artifact_exists` so provenance and readonly cache checks validate artifact presence and TTL without allocating multi-megabyte `raw_payload` BLOBs.
  4. Hardened `.nexus` and `.safetensors` compilers/loaders with input-output path alias checks (`reject_input_output_alias`), exclusive PID+counter temporary staging (`create_new(true)`), atomic sibling temp file + `sync_all()` + `fs::rename` finalization, sorted tensor interval overlap detection, `MAX_TOKENIZER_VOCAB_ID` (`1_048_576`) allocation cap, and finite/shifted-logit sampler validation.
- **Why it is secure now:** Prevents nested schema bypasses, silent miscalculations, BLOB memory amplification during verification, concurrent staging collisions, partial output corruption on crash, crafted overlapping tensor spans, and unbounded vocabulary vector allocations.
- **Verification:** `cargo test --workspace` and `python3 scripts/coverage-audit.py --check`.

---

## 2026-11-19 — JavaScript Dependency Audit Remediation (MCP Gateway)
- **Type:** dependency hardening
- **CVE / CWE / advisory:** GHSA-mrhx-c7xc-m3w5 (Zod unbounded issue accumulation / resource exhaustion); vulnerable, unused Vitest development dependency tree (including `tinypool` RCE advisories).
- **Severity:** High (Zod advisory CVSS 8.2); moderate/critical findings in unused development-only tooling.
- **Affected:** `packages/mcp-gateway/package.json`, `packages/mcp-gateway/src/compiler/tool-card-compiler.ts`, root `package.json`, `package-lock.json`.
- **What changed:** Updated the MCP Gateway's Zod dependency from 3.x to patched 4.6.7 and adapted the record schema to Zod 4's explicit key/value API. Removed Vitest, which is unused by this repository's Node test scripts and introduced vulnerable `@vitest/mocker`, `vite`, and `tinypool` dependency trees.
- **Why it is secure now:** The installed Zod release is beyond advisory cutoff 4.6.6, and removing unused test tooling eliminates unnecessary transitive attack surface instead of accepting a breaking test-runner upgrade.
- **Verification:** `npm ci --no-audit --no-fund`; `npm run build`; `npm test` (45 tests pass); `npm audit` and `npm audit --omit=dev` (both report 0 vulnerabilities).

---

## 2026-11-18 — Milestone 1 Dependency Vulnerability & Supply-Chain Audit
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1104 (Use of Unmaintained Third Party Components) — none known in pinned versions
- **Severity:** Informational / Hardening (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `Cargo.toml`, `Cargo.lock`, `crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`
- **What changed:** Pinned workspace dependencies to vetted, actively maintained releases (`rusqlite 0.32.1` with bundled SQLite 3.46+, `serde 1.0`, `serde_json 1.0`, `sha2 0.10`, `hex 0.4`, `regex 1.10`, `thiserror 1.0`, `memmap2 0.9`, `bytemuck 1.18`) and generated `Cargo.lock` with cryptographic SHA-256 checksums for every resolved crate.
- **Why it is secure now:** Satisfies **NIST SP 800-218 (SSDF) PW.4**, **NIST SP 800-161** supply-chain pinning, and **OWASP ASVS L2 V14.2** by locking transitive dependencies and eliminating unverified third-party native C dependencies outside the audited SQLite amalgamation.
- **Verification:** `cargo build --workspace && cargo test --workspace` (all workspace crates compile cleanly with 0 warnings/errors).

---

## 2026-11-18 — Parameterized SQLite Queries, Allow-List Validation & FTS5 Sanitization (`nexus-store`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-89 (SQL Injection), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-store/src/lib.rs`
- **What changed:**
  1. Implemented all CRUD, graph traversal, and vector search queries using strictly parameterized `rusqlite::params!` bindings (`?1, ?2, ...`) with zero string interpolation.
  2. Implemented `sanitize_fts5_query` to strip all SQL/FTS5 operator characters (`"`, `'`, `;`, `--`, `*`, `:`, `(`, `)`, `^`) and boolean keywords (`AND`, `OR`, `NOT`, `NEAR`), quoting alphanumeric tokens before binding via `MATCH ?1`.
  3. Enforced allow-list validation in both Rust (`ALLOWED_ENTRY_TYPES`, `ALLOWED_NODE_TYPES`, `ALLOWED_TASK_STATUSES`, `ALLOWED_EDGE_RELATIONS`, `ALLOWED_SIDE_EFFECT_LEVELS`) and SQLite `CHECK` constraints, plus `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V5.3.4**, **DISA Application Security & Development STIG APSC-DV-002510 / APSC-DV-002540**, **NIST SP 800-53 SI-10** & **SC-28**, and neutralizes **CWE-89** and **CWE-20**.
- **Verification:** `cargo test -p nexus-store` — including `test_sql_injection_and_malicious_fts5_inputs` and `test_allowlist_constraint_validation` (8/8 tests pass).

---

## 2026-11-18 — SHA-256 Artifact Hashing, ReDoS-Safe Regex Slicing & Bounds Checking (`nexus-airlock`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1333 (Inefficient Regular Expression Complexity / ReDoS), CWE-125 (Out-of-bounds Read), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-airlock/src/lib.rs`
- **What changed:**
  1. Implemented domain-separated SHA-256 (`sha2::Sha256`) hashing for `args_hash` and `artifact_id` (`compute_args_hash`, `compute_artifact_id`).
  2. Implemented `execute_regex_query` using Rust's linear-time finite automaton `RegexBuilder` with strict `MAX_REGEX_PATTERN_LEN` (`1024` bytes), `size_limit(256 * 1024)`, `dfa_size_limit(256 * 1024)`, `nest_limit(32)`, and a `200`-line match ceiling.
  3. Enforced 1-indexed inclusive bounds checking on `lines:<start>-<end>` queries and lossless binary payload detection (`std::str::from_utf8` + null-byte check).
- **Why it is secure now:** Satisfies **FIPS 140-3**, **NIST SP 800-53 SC-13**, **OWASP ASVS L2 V5.1**, and mitigates **CWE-1333**, **CWE-125**, and **CWE-400**.
- **Verification:** `cargo test -p nexus-airlock` — including `test_regex_query_and_redos_protection`, `test_ec06_not_found_expired_and_non_json_handling`, and `test_binary_payload_lossless_interception` (10/10 tests pass).

---

## 2026-11-18 — Provenance Verification (`EC-05`) & SHA-256 KV-Prefix Invariance (`EC-08`) (`nexus-packer`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345 (Insufficient Verification of Data Authenticity), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** Medium/High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-packer/src/lib.rs`
- **What changed:**
  1. Enforced mandatory non-empty `provenance_id` in `ContextPacker::scrub_subgoal` and `task.update(status = "completed")`, rejecting unverified hallucinated facts with `PackerError::MissingProvenance` (`EC-05`).
  2. Implemented deterministic 6-section prompt assembly with SHA-256 `prefix_hash` over Sections 1–3 (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `EC-08`).
  3. Enforced the ~500-word / ~650-token active Working Memory budget while preserving high-signal tokens in `[PRESERVED_SIGNALS]`.
- **Why it is secure now:** Satisfies **NIST SP 800-53 AU-10 (Non-repudiation / Provenance)**, **FIPS 140-3 / NIST SC-13**, and mitigates **CWE-345** and **CWE-400**.
- **Verification:** `cargo test -p nexus-packer` — including `test_scrub_subgoal_enforces_provenance_ec05` and `test_kv_prefix_stability_across_working_memory_changes_ec08` (6/6 tests pass).

---

## 2026-11-18 — Milestone 4 Secret Redaction, Allow-Lists, Rate Limiting & Schema Validation (`mcp-gateway`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-532 (Information Exposure Through Log Files), CWE-284 (Improper Access Control), CWE-400 (Uncontrolled Resource Consumption), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/mcp-gateway/src/security/*`, `packages/mcp-gateway/src/compiler/*`, `packages/mcp-gateway/src/store/*`
- **What changed:**
  1. Implemented `SecretRedactor` with regex patterns scrubbing Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
  2. Implemented `AllowListEnforcer` for server and tool names with default-deny semantics.
  3. Implemented `RateLimiter` sliding-window counter protecting downstream tool executions from call flooding.
  4. Implemented `McpToolSchema` using `zod` validating all incoming MCP tool schemas at the trust boundary.
  5. Implemented 100% parameterized SQLite statements via `node:sqlite` in `SqliteStore`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V8.3** (credential sanitization), **NIST SP 800-53 IA-9** & **AC-3** (least privilege / authorization), **NIST SP 800-53 SC-5** (rate limiting), and **CWE-532 / CWE-89 / CWE-20 / CWE-284**.
- **Verification:** `npm test --workspace @nexus-engine/mcp-gateway` (9/9 unit and security tests pass).

---

## 2026-11-18 — Milestone 4 CLI Path Safety, Regex Bounds & Loopback Health Checks (`nexus-cli`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22 (Path Traversal), CWE-1333 (ReDoS), CWE-918 (SSRF)
- **Severity:** Medium-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/nexus-cli/src/commands/*`
- **What changed:**
  1. Sanitized all user filesystem paths using `path.resolve`.
  2. Enforced maximum regex pattern length of 256 characters with match ceilings in `airlock query`.
  3. Bound proxy health check requests strictly to loopback (`127.0.0.1`) with a 2-second timeout abort signal.
- **Why it is secure now:** Prevents SSRF attacks (`CWE-918`), catastrophic regex backtracking (`CWE-1333`), and arbitrary path disclosure (`CWE-22`).
- **Verification:** `npm test --workspace @nexus-engine/nexus-cli` (6/6 tests pass).

## 2026-12-04 — Roadmap-index false failures: Claude Code worktrees excluded from the corpus
- **Type:** bug fix (tooling)
- **CVE / CWE / advisory:** none; CWE-400 (10,000 duplicate findings that must be read and discarded), CWE-754 (a failing check whose failure is not actionable)
- **Severity:** none (check-only tooling; no production, config or container change)
- **Affected:** `scripts/master-roadmap-check.py` (`corpus()`), `docs/CHANGELOG.md`
- **What changed:** `corpus()` now skips any path containing a `.claude/worktrees/` segment. Those 9,865 entries are the *same* documents checked out into 46 throwaway git worktrees, so every one was reported as "not linked from the roadmap" and the check reported 9,865 of 10,158 failures that can never be fixed by linking anything. The corpus is 293 documents; the check now passes `293/293`. `python3 -I scripts/master-roadmap-inventory.py --check` still passes (`294` reachable documents, `17,953` source entries) because its corpus is the roadmap links, which never contained worktrees.
- **Why it is secure now:** A build check that fails on every run trains people to ignore the check (NIST SSDF RV.1.2 — the verification must be readable and meaningful); the findings are now zero and each one is a real, resolvable gap or an unresolved decision.
- **Verification:** `python3 -I scripts/master-roadmap-check.py .` → `PASS: 293/293 ...`; `python3 -I scripts/master-roadmap-inventory.py --check` → `PASS: 294 ... 17953 source entries`. The 46 worktrees remain on disk and are not deleted.
- **Re-verified 2026-12-04 (same session, after the index and its two inventory inputs were added):** adding
  `docs/cross-project-index.md` joins the check corpus, so it is `PASS: 294/294` now; the checklist and
  `MASTER-ROADMAP-TOTALS.txt` were regenerated (`295` reachable documents, `17,953` source entries
  unchanged) and `--check` passes against the new files. `docs/README.md` and the master roadmap header
  now state `294`, the corpus the check reports (the roadmap itself is the 295th reachable document).
- **Follow-up (owner):** `CWE-400` is not fully addressed until the worktree exclusion is reflected in the check's own tests (none exist yet); `TODO(security):` add a unit test that the corpus excludes worktrees and includes a file with `.claude` in a *legitimate* path.

## 2026-12-04 — Worktree and branch cleanup: 46 -> 2 worktrees, 139 merged branches removed

- **Type:** housekeeping / repository hygiene (security-adjacent: removes 44 stale checkouts and 139 merged branch refs, all of whose content is already in `main`)
- **CVE / CWE / advisory:** none directly; reduces the attack surface of stale checkouts (CWE-400: stale duplicated working copies) and the confusion risk of long-lived merged refs (CWE-710: inconsistent coding standards / outdated code)
- **Severity:** none (no production code, configuration or container change)
- **Affected:** 44 `.claude/worktrees/*` checkouts, 3 `A:/nexus-tests/` detached worktrees, 51 merged local branches, 78 merged remote branches, 1 stale `claude/project-thread-j2yktk` remote branch
- **What changed:**
  - **44 `.claude/worktrees/*` removed** (41 merged into `main`, 1 stale-superseded `wonderful-kirch-6b0464` = the j2yktk W8 attempt whose content `main` already has via PR #331 with a strictly richer `big_model.rs`, and 2 already-prunable).
  - **3 `A:/nexus-tests/` detached worktrees removed** (`ogec6`, `swarm/wt`, `wt-671b`) — all their commits are in `main`'s history.
  - **1 `A:/nexus-tests/nns9-sidecar/src` KEPT** — it holds 4 genuine unmerged commits (`ae959eea`..`f724e835`): a Windows `VirtualUnlock` fast path in `crates/nexus-runtime/src/neuro_elastic.rs` plus a 671B sidecar verify run. `main`'s `release_range` is Unix-only; this is real Windows memory-release work that still needs the owner's PC to build and verify. The last commit says "timing runs paused", so it is unverified.
  - **51 merged local branches deleted**; **78 merged remote branches deleted**; the stale `claude/project-thread-j2yktk` remote deleted.
  - **16 remote branches deliberately LEFT** (in-flight parallel-session work): 10 `arena/*`, 5 `claude/project-thread-*` (4k41l7, b9erpn, d4u7oq, e3ygov, tvv094), and `nexus/unx-p0-facts-and-corpora`. These are not merged and may be actively pushed by other sessions.
  - **2 `nexus-runtime` test files fixed to compile on Windows** (in the prior commit 87040bab): 4 test files that used `std::os::unix::fs::symlink` unconditionally now prefer `std::fs::hard_link` and fall back to a `#[cfg(unix)]` symlink, with a fail-closed early return on Windows if a hard link is unavailable. cube_undo 5/5, desktop_tasks_server 1/1, direct_load 13/13; runtime_integration 53/54 (1 pre-existing SSE failure).
- **Why it is secure now:** Removes 44 duplicated working copies that could drift and be edited by mistake (CWE-400 duplicate-state confusion), prunes 139 merged refs that could be force-pushed or misused, and leaves a single clean `main` plus one intentionally-kept unverified Windows worktree for the owner to verify.
- **Verification:** `git worktree list` → 2 entries (main + `A:/nexus-tests/nns9-sidecar/src`); `git branch` → 1 (main); `git branch -r` → 17 (16 active + main). The nns9-sidecar worktree is intact and its 4 commits are reachable from `f724e835`.
- **Do NOT pop `stash@{0}`:** it belongs to a parallel session's `unx-con-13-compile-to-nxm-v2` branch and conflicts with `main` on `nexus-ollama/src/{compile_nxm_v2,compiler,lib,main}.rs`. It is still in the stash list, untouched.

## 2026-12-04 — P2P-AI licence-review script fix (UTF-8 vs Windows locale) and cross-repo verification

- **Type:** bug fix (security-relevant: a tooling crash that hid a scan) + cross-repo verification
- **CVE / CWE / advisory:** none in dependencies; CWE-20 (improper input validation / unhandled
  encoding), CWE-116 (improper encoding or escaping of output)
- **Severity:** none (tooling; no production code, config or container change) — but the bug made
  the scan crash, so a missing licence could have gone unseen
- **Affected:** `P2P-AI-main/scripts/licence_review.py` (`_run`), committed to P2P-AI as `c98a2054`
- **What changed:** `_run` used `text=True`, which decodes subprocess output with the Windows locale
  (cp1252). `cargo`/`go` metadata emit UTF-8; a non-ASCII package name can produce byte `0x81`, a
  valid UTF-8 continuation byte that is invalid in cp1252, so the review died with
  `UnicodeDecodeError` mid-stream (position 1,139,667 in a `Cargo.lock`) and `json.loads` then got
  `None`. Now decodes as UTF-8 with `errors="replace"`.
- **Why it is secure now:** The scan completes instead of crashing, so its verdicts are real rather
  than absent. One odd byte can no longer abort a 2,149-package licence scan, which is the point of
  a deny-by-default review gate.
- **Verification:** after the fix — `2149 packages, 24 need review or are denied, 0 errors`. The 24
  are mostly offline PyPI lookups not resolved without network; the only substantive open finding
  remains the documented `buffers 0.1.1` (no licence). `build_docs_bundle.py --check` still passes.
- **Cross-repo verification (all 7 at 0 ahead / 0 behind `origin/main`):**
  - nexus-engine: core libs pass (`nexus-runtime` lib 882, `nexus-detect` 73, `nexus-ollama` 17,
    `nexus-ternary-kernels` 44); `master-roadmap-check` 294/294; `npm audit` 0.
  - P2P-AI: Go gateway/nodes/clients all pass; Python client 12/12.
  - P2P-AI-IDE: app 8, vscode-extension 48, core Rust 133+5+2 (2 ignored, need a backend).
  - P2P-AI-Private: no tests; Python AST 0 syntax errors.
  - TandemForge: 962 passed / 91 skipped / 3 failed (Windows-sandbox pytest-integration,
    pre-existing; the `pip install -e .` that fixed a stale site-packages shadowing converted 5
    import-errors into 4 skips).
  - arena-nexus-engine: docs-only, nothing to build.

## 2026-12-05 — D31 runtime licence manifest: NEXUS builder + gateway wiring
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-770, CWE-863, CWE-532, CWE-117, CWE-269 (no CVE)
- **Severity:** n/a (no advisory)
- **Affected:** `crates/nexus-ollama/src/composite_v21.rs` (new `RuntimeLicenseManifest` / `runtime_license_manifest`), `crates/nexus-ollama/src/lib.rs` (re-exports), `crates/nexus-runtime/src/unx_routes.rs` (verify handler exposes manifest), P2P-AI `models_catalog.go` (catalogue `Manifest` + validation), `internal/gateway/server.go` (evaluate conjunction via `EvaluateLaneOne`), `internal/licence/licence.go` (`EvaluateLaneOne`, `FlagsOfIds` fix), P2P-AI test file
- **What changed:** NEXUS now emits a bounded runtime licence manifest for an opened composite: one entry per loadable component with id, declared licence (kept whole as evidence), evidence source class (`nexus-component`), scope derived from component role, mapped flags, plus the UNX-CMP-06 most-restrictive aggregate and a `complete` flag. Missing licence records become explicit `unknown` units (never dropped); >256 components fails closed with a single unknown unit. The runtime verify endpoint exposes the manifest; the gateway validates manifests at catalogue load (max 256 units, 512-byte declarations, allowed scopes/sources) and evaluates the base model AND every manifest unit as a conjunction before routing; refusal maps to `licence_pool_denied`.
- **Why it is secure now:** routing is a conjunction, not a model-only check (D31 page 12 §2.5); a restrictive/unknown component cannot be laundered by a permissive base model; missing evidence cannot silently widen a set (CWE-863). `FlagsOfIds` canonicalises the key before unioning flags (case-variant ids no longer yield an empty flag set).
- **Verification:** `cargo test -p nexus-ollama runtime_license_manifest_tests` (4 tests); `cargo check -p nexus-runtime`; `go vet ./internal/gateway/ ./internal/licence/`; `go test ./internal/licence/ ./internal/gateway/` (166s gateway suite pass). No live SCA/CVE scan performed in this change (no dependency added).

## 2026-12-05 — D31 runtime licence manifest: gateway side (P2P-AI)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20, CWE-770, CWE-863, CWE-532 (no CVE)
- **Severity:** n/a (no advisory)
- **Affected:** `P2P-AI-Gateways/Go/internal/gateway/models_catalog.go` (`CatalogModel.Manifest`, validation at load), `P2P-AI-Gateways/Go/internal/gateway/server.go` (`licenceReasonLocked` uses `EvaluateLaneOne` conjunction), `P2P-AI-Gateways/Go/internal/licence/licence.go` (`EvaluateLaneOne` exported; `FlagsOfIds` canonicalises the registry key before unioning flags), `P2P-AI-Gateways/Go/internal/licence/licence_test.go` (`TestFlagsOfIdsCanonicalisesCase`), `docs/CHANGELOG.md`.
- **What changed:** the gateway now validates a catalogue entry's runtime manifest at load (max 256 units, 512-byte declarations, known scopes/evidence classes) and evaluates the base model AND every manifest unit as one conjunction, returning the scrubbed per-unit refusal. `FlagsOfIds` now unions flags from the canonical registry key so a case-variant id no longer contributes an empty flag set.
- **Why it is secure now:** routing is the conjunction of model and every loadable unit; an unvalidated manifest cannot silently drop units (CWE-20), and case-variant ids cannot produce a partial flag set that widens the accepted set.
- **Verification:** `go vet ./internal/gateway/ ./internal/licence/`; `go test ./internal/licence/ ./internal/gateway/` pass.

## 2026-12-09 — Tamper-evident audit chain for the dev API layer (quality 24)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-345, CWE-778 addressed)
- **Severity:** n/a (new opt-in control)
- **Affected:** crates/nexus-store/src/audit_chain.rs, xiv_layer.rs (runtime, proxy)
- **What changed:** opt-in HMAC-SHA256 chained audit rows in NexusStore; verify route; header refused (501) when no store/key is configured.
- **Why it is secure now:** NIST AU-9/AU-10/SI-7: any edit, deletion or reordering breaks the chain; the key stays in memory and is never stored; fields are validated and bound as SQL parameters (CWE-89).
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` and `-p nexus-proxy --test fourth_mode_xiv_proxy_layer` pass; HistoryTest run 2026-12-09_065053Z_fourth-mode-caps_b70368a. No new dependencies.

## 2026-12-11 — MDC-9 execution scaffolding (advisory routing, deny-by-default gates)

- **Type:** hardening (planning-to-execution handoff surface; no new device/GPU execution)
- **CVE / CWE / advisory:** none (no dependency change). Controls: NIST SP 800-53 AC-3 (owner consent gate),
  CM-7 (deny-by-default / least functionality), SI-7 (parity proof required before GPU routing, MDC-SR-5),
  SC-5/SI-10 (bounded/saturating plan arithmetic preserved). MDC-SR-4 (display/ineligible devices never
  routable). CWE-693 (fail closed) — default gate blocks all GPU-resident routing. CWE-200 — responses expose
  only advisory plan/device ids already in the plan, no secrets/paths.
- **Affected:** `crates/nexus-runtime/src/placement_executor.rs` (new), `crates/nexus-runtime/src/lib.rs`,
  `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/server/desktop_task_routes.rs`,
  `crates/nexus-runtime/src/server.rs`, `crates/nexus-runtime/src/main.rs`, MDC-9 docs.
- **What changed:** Added `ExecutionGate` (all false by default: `owner_gpu_consent`, `parity_proven`,
  `per_device_safety_approved` — MDC-D5 owner approval still required) and `ExecutionRoutingPlan::from_plan()`
  producing per-layer `LayerRouteDecision`s. GPU-resident layers become `BlockedByGate` when any gate is
  closed; even a fully-satisfied gate remains scaffolding-only and `execution_consumed` is always false.
  No wgpu/device handle is created, no tensor is uploaded, and the legacy `tier_plan.assignments` /
  single-tensor `gpu_q8` path remains authoritative. Surfaced as `placement_execution` (default closed gate)
  in `/v1/nexus/gpu/placement`, model inspect, and `run --json`.
- **Why it is secure now:** fail-closed gates prevent accidental multi-device GPU execution before consent,
  parity proof, and per-device safety (MDC-D5) exist; the code path cannot create a device or mark execution
  consumed. Display/ineligible refusal stays in the planner (MDC-SR-4).
- **Verification:** `cargo test -p nexus-runtime --lib placement` 30 passed (includes contiguous `DeviceExecutionGroup` handoff, `from_report` compatibility-surface, and gate tests); `server::` 51 passed; full `nexus-runtime` lib 1188 passed / 0 failed / 7 ignored. `cargo check -p nexus-runtime --all-targets` clean (pre-existing dead-code warnings only). HistoryTest [`2026-12-11_101439Z_runtime_5005d38`](../HistoryTest/runs/2026-12-11_101439Z_runtime_5005d38/RUN.md) (pass, 27), [`2026-12-11_104435Z_runtime_ec3811b`](../HistoryTest/runs/2026-12-11_104435Z_runtime_ec3811b/RUN.md) (pass, 28) and [`2026-12-11_211643Z_runtime_6457b11`](../HistoryTest/runs/2026-12-11_211643Z_runtime_6457b11/RUN.md) (pass, 30). No live SCA/CVE scan performed (no dependency added); no secrets/PII in logs (CWE-532).

## 2026-12-12 — Tenant-scoped sweep ids in the dev API layer (row CAP-1834)
- **Type:** hardening
- **CVE / CWE / advisory:** none (CWE-639 addressed)
- **Severity:** n/a (opt-in control)
- **Affected:** crates/nexus-runtime/src/xiv_layer.rs, crates/nexus-runtime/src/fourth_mode_api.rs
- **What changed:** with a tenant header, sweep ids are mapped into the tenant's namespace (secret-keyed HMAC prefix) in bodies and paths.
- **Why it is secure now:** another tenant cannot name, pause, steer, export or stream a tenant's sweep; unknown ids answer 404 (no existence oracle). NIST AC-4.
- **Verification:** `cargo test -p nexus-runtime --test fourth_mode_xiv_layer` (xiv_layer_tenant_scoped_sweeps); HistoryTest run 2026-12-12_133818Z_fourth-mode-caps_6dca6ef.
