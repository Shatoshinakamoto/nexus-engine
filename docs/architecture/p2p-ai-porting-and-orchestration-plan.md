# P2P-AI Porting, Bundling & Unified Desktop Orchestration Plan

**Status:** Architecture & Integration Plan (`nexus-engine` v2.9+, refreshed 2026-11-25 for `P2P-AI` ADR-031 & ADR-034 — `NX-P11`)
**Source Repository Inspected:** [Shatoshinakamoto/P2P-AI](https://github.com/Shatoshinakamoto/nexus-engine) — upstream [`Shatoshinakamoto/P2P-AI`](https://github.com/Shatoshinakamoto/P2P-AI) (checked via `gh api` against `main`)
**Target Desktop Surfaces:** **NEXUS Desktop** (`claude-rust` Tauri backend + `claude-ui` interface; legacy shells in `deprecated/`), `crates/nexus-proxy`, `crates/nexus-runtime`

---

## 1. Inventory of Inspected `P2P-AI` Components to Port & Orchestrate

Direct inspection of `Shatoshinakamoto/P2P-AI` (updated for **ADR-031**, which consolidated P2P-AI onto the **Go gateway only** and retired secondary/TypeScript gateways, and **ADR-034**, which standardized volunteer and desktop setups on **Go nodes only** rather than five separate node languages) maps cleanly onto NEXUS's Sliced Execution & P2P Audit Swarm goals:

| `P2P-AI` Component | Stack & Inspected Paths | Security & Runtime Guarantees | How It Integrates into NEXUS |
| :--- | :--- | :--- | :--- |
| **`P2P-AI-Desktop/core`** (`p2p_desktop_core`) | Rust (`serde`, `serde_json`, `regex` linear-time, `sha2` 0.10.9, `base64` 0.23.1, `ureq` 3.5.2 w/ `rustls`, `ring` 0.17.14) across `options.rs`, `args.rs`, `issue.rs`, `join.rs`, `admin.rs`, `keys.rs`, `federation.rs`, `network.rs`, `master_list.rs`, `split.rs`, `security.rs` | Fail-closed `options.json` validation (`CWE-20`), linear regex (`CWE-1333`), argument arrays without shell strings (`CWE-78`/`CWE-88`), secret redaction (`CWE-532`), Ed25519 master-list verification (`ring`), pinned CA join files | Port directly into NEXUS Rust workspace as a shared crate (`crates/nexus-p2p-core` or embedded module in `nexus-runtime` / `claude-rust`) to drive node/gateway provisioning, join files, and API keys from NEXUS Desktop. |
| **`P2P-AI-Nodes/Go`** (`NODE-SPEC.md`, **ADR-034: Go nodes only in setups**) | Go static node binary (`P2P-AI-Nodes/Go`; earlier Python/TS/Rust/C++ node variants are no longer shipped in setups per ADR-034); `/v1/node/{hello,auth,capabilities,heartbeat,events,command_result}` | Outbound-only HTTPS to gateway (no inbound volunteer port needed), owner-only Ed25519 key files (`0600` / protected DACL), signed command envelopes w/ TTL & replay cache, `wait_ms` instant pickup, hard max-2 loaded models + `ollama_url` SSRF check | Bundle the single Go node (`p2p-node`) as a supervised opt-in sidecar alongside `nexus-proxy`/`nexus-runtime`, pointed at NEXUS (`p2p-ai` profile, ADR-033) or host Ollama over loopback. |
| **`P2P-AI-Gateways/Go`** (**ADR-031: Go gateway only**) | Go gateway + federation hub + `P2P-AI.md` flow & draft-sync engine (ADR-031 retired the separate TypeScript `decentralized/` gateway so P2P-AI ships the Go gateway alone) | Trust tiers (`private`, `trusted`, `public`), hash-only key storage, constant-time compare, per-IP/per-key rate limits, SSRF guard, HMAC-signed node requests, authoritative tool-loop & test-receipt execution | Expose Gateway role toggle in NEXUS Desktop (`Node`, `Coordinator/Gateway`, `Both`), issuing time-limited `.p2pjoin` bundles & viewing flow stages, copies, drafts, and authoritative test receipts (`NX-P7`, `NX-P9`). |
| **`P2P-AI-Distributed/CPP`** (`P2PG` Wire Protocol v0.1) | C++20 `p2p_stage_head` & `p2p_stage_worker` (`32`-byte `0x50325047` `P2PG` frame header + `ExecutionPlan` `P2PGPU-PLAN-V1` + CRC32) | Stage tiling `[0, layer_count)` without gaps/overlap, signed execution plans, strict monotonic sequence numbers (`SequenceReplay` / `SequenceGap`), mTLS 1.3 transport target | Merge `ExecutionPlan` semantics with NEXUS `DistributedSwarmCoordinator` (`fourth_mode.rs`) and `P2pSweepPeer`, carrying **512-D `LatentThoughtPacket`** + `.nxm` slice activation frames across peers over mTLS 1.3. |
| **`deploy/volunteer` & `ollama-guard`** | `options.json` schema + Go node + universal sandbox container (ADR-035) + host-first Ollama/NEXUS detection + `ollama-guard` proxy | Host Ollama / `nexus-proxy` (`p2p-ai` profile) first (no duplicate model copies; works with NVIDIA, AMD, and Apple GPUs), internal networks with isolation probe (`NIST SC-7`), blocks `/api/pull` from untrusted containers (`CWE-918`) | Replace ad-hoc Docker configs with NEXUS Desktop probing host Ollama + `nexus-runtime` first and requiring the bearer-token `p2p-ai` profile (`NX-P1`) or `ollama-guard` before allowing remote peer jobs near local inference ports. |

---

## 2. Live Groundwork Shipped in NEXUS Engine v2.9

Before porting full Go/C++ binaries into installers, NEXUS v2.9 establishes the runtime & UI control surface already active on `Tab 05` (**Sliced Execution & P2P Swarm**):
1. **`P2pSweepPeer` Registry & SSRF Guard (`crates/nexus-runtime/src/fourth_mode.rs` + `server.rs`)**:
   - `GET/POST /v1/nexus/distributed/sweep/peers` and `DELETE /v1/nexus/distributed/sweep/peers/:peer_id` register connected user workstations with their local `(concurrency_m, slice_size_b)`, CPU/GPU/RAM targets, and `P2P-AI` trust tiers (`private`, `trusted`, `public`).
   - `validate_p2p_peer_endpoint` rejects embedded credentials, control bytes, wildcards (`0.0.0.0`, `::`), and cloud metadata IPs (`169.254.*`) per `CWE-918`.
2. **Collaborative Multi-User Full Audit Sweep Planner (`POST /v1/nexus/distributed/sweep/plan`)**:
   - Feeds all online `P2pSweepPeer` workstations into `DistributedSwarmCoordinator`, computing disjoint `0..total_unit_slices` batches, `1B`-token project chunk partitioning (`context_chunks_per_peer`), `network_waves_required`, and exact `speedup_factor` vs. solo execution.
3. **Autonomous Governor Peer Offload (`POST /v1/nexus/governor/evaluate`)**:
   - When host CPU/GPU/RAM exceeds user targets OR project context grows up to `1,000,000,000` (`1B`) tokens and `allow_p2p_sweep_offload` is checked, the governor switches to `distributed_p2p_offload` and splits waves across connected peers automatically.

---

## 3. Phased Porting, Bundling & Orchestration Roadmap

### Phase A: Shared Rust Core Port (`crates/nexus-p2p-core`)
- [x] 1. Port `P2P-AI-Desktop/core/src/{options,args,issue,join,admin,keys,control,federation,network,master_list,security}.rs` cleanly into a new workspace crate `crates/nexus-p2p-core`. *(Done 2026-12-07: `crates/nexus-p2p-core`, a recorded copy made by `scripts/sync-p2p-core.py` with SHA-256 provenance in `UPSTREAM.json`; the eleven modules plus their closure (`account`, `current`, `hardware`, `observe`, `operator`, `orch`). See [features/nexus-p2p-core.md](../features/nexus-p2p-core.md).)*
- [x] 2. Reuse NEXUS's locked dependency versions (`serde`, `serde_json`, `sha2`, `base64`, `regex`, `reqwest`/`ureq` with `rustls`) — keep `nexus-p2p-core` 100% GUI-free so `cargo test --workspace` verifies join-file cryptographic pinning, Ed25519 master-list verification, and `options.json` allow-listing across Linux, macOS, and Windows. *(Done 2026-12-07: no new third-party crate; 88 tests (join-file pins, master-list Ed25519 vectors, options allow-list) run in `cargo test --workspace` on Linux (`HistoryTest/runs/2026-12-07_210933Z_p2p-core_d794d28`); the Windows run is on the PC pass list, macOS needs a Mac.)*
- [ ] 3. Expose typed Tauri commands in **NEXUS Desktop** (`claude-rust/`) + Axum `/v1/nexus/p2p/*` owner-local endpoints (enabled behind `--enable-p2p-control` or localhost UI actions, never exposed on the `p2p-ai` volunteer profile) so NEXUS Desktop shares the exact same join-file, API-key, and node-approval implementation. *(Partial 2026-12-07: `nexus-runtime serve --enable-p2p-control` serves `/v1/nexus/p2p/control{,/options,/args,/join}` (off by default, refused on the volunteer profile, management-guarded) and NEXUS Desktop reaches them through the bridge actions `p2pControlStatus/Options/Args/Join`; API-key issuance and node approval are not exposed yet.)*

### Phase B: Sidecar Binary Bundling & Host-Ollama-First Supervision
- [x] 1. **Installer Layout** (single **NEXUS Desktop** Tauri package across Linux `.AppImage`/`.deb`, macOS `.dmg`, Windows MSI/NSIS): *(Done 2026-12-07 for the parts below marked done: `package.mjs --p2p <folder>` (`claude-rust/scripts/p2p-sidecars.mjs`).)*
   - [x] `bin/nexus-proxy` & `bin/nexus-runtime` (always bundled core Rust binaries) *(`--services`, since PR 5.)*
   - [x] `bin/p2p-node` (Go `P2P-AI-Nodes/Go` static binary — sole shipped node implementation per **ADR-034**) *(Done 2026-12-07: identity checked with `--version`, SHA-256 in the manifest; tested with a real Go build.)*
   - [x] `bin/p2p-gateway` (Go `P2P-AI-Gateways/Go` static binary — sole shipped coordinator gateway per **ADR-031**) *(Done 2026-12-07: identity checked by its fail-closed start without settings; SHA-256 in the manifest.)*
   - [ ] `bin/p2p-stage-worker` (optional C++20 `P2P-AI-Distributed/CPP` binary when CUDA/Vulkan multi-node layer/slice tensor pipelines are enabled) *(Open: the C++ build fetches dependencies from github.com archives, which the cloud proxy refuses; build and bundle on the PC. NEXUS's own Rust stage worker (`p2pg_stage`) covers the same protocol.)*
   - [x] `share/p2p/options.json` (immutable schema verified by SHA-256 at load) *(Done 2026-12-07: packaging refuses a list whose SHA-256 differs from `UPSTREAM.json`; the runtime computes the hash of its compiled-in copy at load and a test pins it.)*
- [x] 2. **Process Supervision & Fail-Closed Defaults**: *(Done 2026-12-07 for p2p-node: `crates/nexus-runtime/src/p2p_node_setup.rs`, see `docs/features/nexus-p2p-core.md` section 5b. p2p-gateway hosting stays with the P2P-AI setup.)*
   - [x] Spawn `p2p-node` / `p2p-gateway` from `claude-rust` strictly via argument arrays (`Command::new` without a shell, `CWE-78`), fixed flags from `nexus-p2p-core::build_args`, owner-only `secrets/` (`0600` POSIX / protected DACL Windows), and loopback-only local status binding. *(Done 2026-12-07: `POST /v1/nexus/p2p/control/node/{prepare,start,stop}`: argument array `--config <path>` through the supervisor (program only from `NEXUS_SUPERVISOR_DIR`), folder 0700 and files 0600 (Unix; Windows relies on the profile folder's ACL, PC check), status server on 127.0.0.1. The real Go node loads the written config and runs and stops under the supervisor in the cloud.)*
   - [x] **Host-First Reuse**: Point `p2p-node` at `nexus-proxy` (`--profile p2p-ai`) or through a loopback `ollama-guard` filter onto the user's running host Ollama (`:11434`) or `nexus-runtime` (`:11436`), ensuring zero duplicate model storage and full access to AMD, Apple Metal, and NVIDIA GPUs. *(Done 2026-12-07 for host Ollama: the node is pointed at loopback `http://127.0.0.1:11434` (no second model store, the host's own GPU support); a NEXUS volunteer runtime as backend (`model_engine: nexus` + profile token) is still to do.)*

### Phase C: Unified P2P Sliced Execution & `P2PG` Wire Convergence
- [ ] 1. Unify `P2P-AI-Distributed/CPP` `ExecutionPlan` (`P2PGPU-PLAN-V1`) with `nexus-runtime` `DistributedCycleSchedule` so signed Go gateway plans can dispatch either: *(Partial: see the two lines below.)*
   - [x] Layer-contiguous GGUF stages (`[layer_begin, layer_end)`) OR *(Done earlier: `crates/nexus-p2pg` (byte-compatible `P2PGPU-PLAN-V1` plans, frames, sealed messages) and `nexus-runtime` `p2pg_stage` / `p2pg_tls` (mutual TLS 1.3), ADR-038 E4.)*
   - [ ] `.nxm` v2 Micro-Cell slices + `LatentThoughtPacket` (`512`-D float32 universal anchor subspace) over mutually authenticated **TLS 1.3 + ChaCha20-Poly1305 AEAD** (`P2PG` frame protocol v0.2). *(Open: `LatentThoughtPacket` exists only inside `fourth_mode.rs`; no P2PG v0.2 frame carries it yet.)*
- [x] 2. Enforce NEXUS's `NxDatasetLedger` & Airlock secret scrubbing (`scrub_secrets_for_mesh`) before any prompt, `1B`-token project chunk, or audit finding crosses the P2P wire, preventing accidental API key / PEM exfiltration (`CWE-798`). *(Done 2026-12-07: `crates/nexus-runtime/src/mesh_egress.rs` is the one wire-side check. It lists every outbound text path (`EgressPath::ALL`: mesh delta rows (scrub), ledger exports (refuse), DIAG-6 public reports (refuse)) and shares one marker list and boundary rule. The mesh delta now also scrubs the DPO negative and tags, which the write path left alone. Stage traffic (activations), slice pieces and `.nxu`/`.nxn` blobs carry no free text. See `docs/features/mesh-egress.md`.)*

### Phase D: Dual Simple / Advanced Desktop Experience
- [ ] **Simple Mode (`AI Councils & Swarm`)**:
  - [ ] One **"Share Compute / Team Sweep"** toggle: *Off (Private Local)*, *Join a Team Sweep (Import `.p2pjoin` file)*, or *Host Team Coordinator (Generate 24h Join File)*. Clear plain-language explanations of what models are shared and live RAM/CPU/GPU bounds. *(Partial 2026-12-07: Swarm › Share compute card (`claude-ui/src/components/ShareCompute.tsx`) with Off / Join (join file checked by P2P-AI's rules in the runtime) / Host (shows the exact gateway setup command); joining and hosting for real wait on the supervision step above, and the live RAM/CPU/GPU bounds are not shown on this card.)*
- [ ] **Advanced Mode (`05 · Sliced Execution & P2P Swarm`)**:
  - [ ] Full Go Gateway TLS CA manager + 30-day expiry banner, API key issuance (stored in OS Keychain / masked on read), attached Go Node trust promotion (`private`/`trusted`/`public`) & quarantine/drain controls, read-only `P2P-AI.md` flow & copy viewer (`NX-P9`), Docker/Container isolation probe readout, and collaborative **Multi-User P2P Full Audit Sweep** speedup monitor. *(Open.)*

---

### 3a. Desktop join-file parsers (found 2026-12-07)

The Connections view's offline join helper (`claude-ui/src/shared/p2p-join.ts`, `claude-rust/core/src/p2p_join.rs`)
follows the older `version: 1` join document of `nexus-p2p-profile`, while P2P-AI now issues `format: "p2p-join/1"`
files (`P2P-AI-Desktop/core/src/issue.rs`). The new Share compute card checks join files with P2P-AI's own parser in
the runtime, so it accepts what P2P-AI issues. Retiring the older helper (or teaching it both formats) is a follow-up.

## 4. Security Boundaries Preserved During Porting
- **Zero Injected Secrets or Shell Concatenation (`CWE-78`, `CWE-532`)**: All CLI flags pass through argument vectors; tokens never appear in logs, URL query strings, or frontend DOM storage.
- **Strict Outbound & Loopback SSRF Guards (`CWE-918`)**: `ollama_url` and `endpoint_url` reject non-HTTP/HTTPS schemes, credentialed authorities, cloud metadata (`169.254.0.0/16`), and arbitrary LAN pivots unless explicitly enrolled via verified `.p2pjoin` TLS cert pins.
- **Hardware Resource Protection (`CWE-400`)**: Every remote job or collaborative slice batch executes inside the local **Autonomous Resource Governor** (`target_cpu_pct`, `target_gpu_pct`, `target_ram_mb`), ensuring volunteering or collaborating never starves the host desktop.
