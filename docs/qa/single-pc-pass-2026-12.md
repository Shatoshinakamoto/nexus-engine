# Single full PC pass: index of every thread's PC checks (December 2026)

Owner, 2026-12-07 20:45Z: finish the universal roadmap from the cloud, then run **one single PC pass** on the
owner's Windows PC. This page is the one place that lists where every PC check lives, in the order the coordinator
set for PC time (2026-12-07 queue). Each plan keeps its own checklist; this index does not copy them, so it does not
go stale when a thread adds a check.

## How to run the pass

- Rules in project memory "long-runs": everything on the **A: drive** (worktrees, temp model folders, outputs),
  never `%TEMP%` on C:; Remote Control in the pre-approved folder; `git worktree add --detach` per commit, removed
  afterwards; no installs, commits or pushes from the PC; do not start apps on the owner's screen unless the check
  needs it. GPU checks follow `docs/security/gpu-safety-rules.md` (no GPU work without the owner's yes).
- Before large-model checks, re-hash big files on A: (a flipped bit was seen 2026-12-01) and clear NTFS compression
  on output folders (2026-12-06 finding).
- Archive each check with `python3 -I scripts/history_test.py add --machine pc ...` and link the run from the
  plan row it closes.
- Windows release builds of `nexus-runtime` (found 2026-12-12 on rustc 1.99.1): rustc overflows its stack while
  compiling candle-transformers 0.11.1 and the build crashes. Set `RUST_MIN_STACK=67108864` (64 MiB) for the build
  shell, e.g. PowerShell `$env:RUST_MIN_STACK = "67108864"; cargo build --release -p nexus-runtime`. That alone was
  enough (commit b8e8264d7 built in 4m57s). It only raises the compiler thread stack; no code or security setting
  changes.

## Checks by thread (coordinator queue order)

| # | Thread / area | Where the PC checks are |
|---:|---|---|
| 1 | Develop tab and NEXUS CLI | [DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md), section "3b. Checklist for the full PC pass" (includes the DOC-10 desktop window check) |
| 2 | Native runtime | [NATIVE-RUNTIME-PLAN.md](../roadmap/NATIVE-RUNTIME-PLAN.md), "Later full PC pass"; [NATIVE-FORMAT-LOADING-PLAN.md](../roadmap/NATIVE-FORMAT-LOADING-PLAN.md), section 9 |
| 3 | Drives and diagnostics | [STORAGE-AND-DIAGNOSTICS-PLAN.md](../roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md), section 6 |
| 4 | Network training | [NETWORK-TRAINING-ROADMAP.md](../roadmap/NETWORK-TRAINING-ROADMAP.md), "Checks for the later full PC pass" |
| 5 | Runtime methods | [RUNTIME-METHODS-PLAN.md](../roadmap/RUNTIME-METHODS-PLAN.md), section 5; multi-device rows in [MULTI-DEVICE-COMPUTE-PLAN.md](../roadmap/MULTI-DEVICE-COMPUTE-PLAN.md) (CPU rows only; GPU MDC-5..19 parked) |
| 6 | Latency | [LATENCY-PLAN.md](../roadmap/LATENCY-PLAN.md), section 6 |
| 7 | Arena suggestions | PC rows in [arena-suggestions-audit.md](../research/arena-suggestions-audit.md); PC-measured ideas in [LATENCY-IDEAS.md](../roadmap/LATENCY-IDEAS.md) |
| 8 | Omnimodal generative cortex | [OMNIMODAL-GENERATIVE-CORTEX-PLAN.md](../roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md), section 9.18 |
| 9 | Neuro-synaptic | [NEURO-SYNAPTIC-PLAN.md](../roadmap/NEURO-SYNAPTIC-PLAN.md), section 7.20 |
| 10 | Peer swarm | [PEER-SWARM-PLAN.md](../roadmap/PEER-SWARM-PLAN.md), section 8a (SWM-11 two-machine pass) |
| 11 | P2P restructure, desktop, release | [pc-pass-desktop-p2p-release.md](./pc-pass-desktop-p2p-release.md) (11 checks) |
| 12 | Coordinator workflows | [COORDINATOR-WORKFLOWS-PLAN.md](../roadmap/COORDINATOR-WORKFLOWS-PLAN.md), section 6 (PC-CWF-5..8) |
| 13 | Settings export, documenter, quality hub | [DOCUMENTER-AND-SUMMARIES-PLAN.md](../roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md) section 7; [QUALITY-HUB-PLAN.md](../roadmap/QUALITY-HUB-PLAN.md) section 8 |
| 14 | Sweep modes | [SWEEP-MODES-ROADMAP.md](../roadmap/SWEEP-MODES-ROADMAP.md), section F |
| 15 | Fourth mode (FM-V) | the list below |
| 16 | P2P-AI restructure (NR-7/8, 14, 15, 18, 21) | the section "P2P-AI restructure (NR) checks" below |
| 17 | Partial-row closure residuals (kind PC items) | [PARTIAL-ROW-CLOSURE-2026-12-12.md](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md): every `PRC-nn (PC)` checkbox |

## Fourth mode checks (FM-V, added 2026-12-07)

The fourth mode contract tests run in the cloud on Linux only. On the PC (Windows, MSVC):

- [ ] FM-PC-1: `cargo test -p nexus-ollama --test fourth_mode_cap_contracts`, `-p nexus-runtime --test
      fourth_mode_cap_contracts`, `-p nexus-proxy --test fourth_mode_cap_contracts`, `-p nexus-airlock`. Expect all
      pass; the evidence run to compare with is `HistoryTest/runs/2026-12-07_213051Z_fourth-mode-caps_7c235bd`.
- [ ] FM-PC-2: CAP-028 segment encryption on Windows: the same test exercises ring's AES-GCM on x86-64 Windows
      (hardware AES path); also time `decrypt_segment_page` on a 1 GiB SEG 4 written to `A:\nexus-tests\fmv\`
      (release build) and record pages per second. No GPU.
- [ ] FM-PC-3: CAP-541 slice latency in a release build on the PC (the test prints debug-build medians; record the
      release medians in the run's NOTES).
- [ ] FM-PC-XI-1: CAP-545 `max_ram_mb` on Windows reads private bytes through `K32GetProcessMemoryInfo`: the
      `cap545_sla_contract_envelope` test (part of FM-PC-1) must see the 16 MiB cap refused (503) there too. CAP-543:
      record the latent exchange median the same test prints in a release build (`--nocapture` in a separate pass).
- [ ] FM-PC-XI-2: CAP-426 cross-machine replay: record a `.nxrepro` capsule in the cloud on the synthetic test model
      (`cap426_nxrepro_capsule_replays_exactly` shows how), copy it with the model to `A:\nexus-tests\fmv\`, and
      replay it on the PC; record `identical` or the first divergent token (SIMD rounding differences are the
      expected cause if any).
- [ ] FM-PC-XI-3: CAP-418..420 on NTFS: `cargo test -p nexus-store --test fourth_mode_coordination_caps` on the PC
      (SQLite WAL locking across connections on Windows; the test uses the OS temp folder, set TMP to
      `A:\nexus-tests\tmp` first so nothing lands on C:).
- [ ] FM-PC-XI-4: CAP-436 GPU probe on a real adapter: with the owner's yes for GPU work, enable GPU Q8
      offload on one tensor (`with_gpu_q8`) and confirm `gpu_q8_probe_failure()` is `None` and the log has
      no CAP-436 line; also run `cargo test -p nexus-runtime --test fourth_mode_cap_contracts cap436` on
      Windows (AVX2 path, probe time in the log).
- [ ] FM-PC-XI-5: CAP-424 on a large model: start `/v1/nexus/sweep/stream` on a big `.nexus` model, send a
      chat to `/v1/chat/completions` mid-sweep, and read `qos::stats()` yield latency from the test log
      (`cargo test --release -p nexus-runtime --test fourth_mode_cap_contracts cap424 -- --nocapture` too).
- [ ] FM-PC-XI-6: CAP-421 on Windows: run the runtime with a large model, leave it idle for 60 s, and compare
      the process working set in Task Manager before and after (the log shows "idle suspension");
      then send a chat and note the first-token time.
- [ ] FM-PC-XI-7: CAP-423 on the PC: with a large model, post a 64 x 8B plan to `/v1/nexus/slices/configure` and
      check the `x-nexus-ram-ceiling` header against Task Manager's available memory; then start a real sweep
      while another program holds most of the RAM and confirm no out-of-memory crash.
- [ ] FM-PC-XI-8: CAP-411 wiring: once the desktop Stop button / CLI Ctrl+C call `interrupt::run_until_interrupt`,
      stop an answer mid-way, add a correction and check the answer continues without re-reading the prompt.
- [ ] FM-PC-XI-9: CAP-430 stagnation escape: run the desktop agent with `NEXUS_STAGNATION_ESCAPE=1` on a task that loops on one search; check the third repeat is refused and the agent changes tool (the agent loop must first read `pivot:*`).
- [ ] FM-PC-XI-10: power-budget scaling on Windows: the Windows reading is built (`power_budget::read_headroom`: RAM through GlobalMemoryStatusEx, battery through GetSystemPowerStatus; no temperature). Still to do on the PC: run the test `windows_live_headroom_measures_ram` and check that the factor drops to 0.50 on battery at 20 % or less.
- [ ] FM-PC-XI-11: tenant root key in hardware: seal `tenancy.key` with the TPM (Windows CNG Platform Crypto Provider) and check `ScopeKeys` derive the same keys after reboot; until then it is a 0600 file.
- [ ] FM-PC-XI-13: dream verifier on Windows: today the verifier refuses to spawn outside Linux x86_64 (no seccomp). Build/run a Job Object + restricted token verifier and check a dream cycle consolidates on the PC, and that the child cannot open files.
- [ ] FM-PC-XI-12: desktop telemetry view: open the desktop (Electron and Tauri), Runtime > **Live telemetry** tab, run a cognitive git merge, a latent exchange and a mesh sync, and check the tab shows the events (topic filter, quick filters, coalesced counts, counters, Pause/Clear) without UI stutter; also run `nexus-runtime telemetry tail --topics mesh.sync --stats` in a terminal and `curl -N` against `/v1/nexus/telemetry/stream` with the management token (at most 60 events per second per id). Built 2026-12-08 by the knowledge mesh thread.
- [ ] FM-PC-XI-14: anchor subspace on real models: fit `anchor_subspace::AnchorMap` for two local models of different widths on the same 2,048 calibration prompts (hidden states of the last layer) and check that translating hidden states from one to the other keeps next-token agreement above the text-relay baseline; also time a 512-D latent packet against sending the same thought as text.
- [ ] FM-PC-XI-15: energy per task on the PC: `energy_task::RaplMeter` needs readable RAPL counters (Linux root or a WSL2 kernel that exposes powercap); on Windows record the same per-route numbers from the Energy Meter / EMI interface and check `EnergyLedger::best_route`.
- [ ] FM-PC-XI-16: tray + phone companion for CAP-439: build a small client that generates `DeviceKeys`, registers with `/v1/nexus/notify/devices`, polls `/v1/nexus/notify/poll` and shows the opened status events in the Windows tray (claude-rust Tauri tray); check that a revoked device gets nothing and that a replayed event is refused.

## Fourth mode Domain VII: SQLite-NX (added 2026-12-07)

- [ ] FM-PC-XI-17: CAP-435 ring IPC off the cloud box: on the Linux server (owner's P2P-AI master host) set `NEXUS_IPC_RING_DIR` for the runtime and `NEXUS_RUNTIME_RING_DIR` for the proxy and run `cargo test -p nexus-proxy --test fourth_mode_ring_ipc -- --nocapture`; note the Node p50/p99 line. On Windows the ring is NOT built (the listener is `cfg(unix)`): decide named pipes vs WSL2 (the PC check is only "the HTTP path still works with the env vars unset").
- [ ] FM-PC-XI-18: Domain XI deep grid column 16 (WebGPU / Vulkan co-execution, CAP-11877 + 25 per copy, 40 ids) and the DMA-BUF profile rows CAP-1638/1646/1654/1662/1670: GPU work needs the owner's yes and the GPU safety rules (`docs/security/gpu-safety-rules.md`); run after the PC GPU harness exists.
- [ ] FM-PC-4: on Windows, `cargo test -p nexus-store --features sqlite-nx --test fourth_mode_cap_contracts` and
  `cargo test -p nexus-proxy --test fourth_mode_cap_contracts -- --test-threads=1`; archive the run. Checks WAL
  snapshot isolation, temp-file cleanup and the page codec on NTFS / x86-64 Windows.
- [ ] FM-PC-5: CAP-247 timing in a release build on the PC: run the store test with `--release -- --nocapture` and
  record the printed on-save median (cloud debug median 2026-12-07: about 4.8 ms); then index this repository's
  `crates/` through `POST /v1/nexus/db/twin/index` and record the time for one saved file.
- [x] FM-PC-6 / FM-PC-VII-3 (built 2026-12-19; PASS 2026-12-20 on main 5413904e, run `2026-12-20_073320Z_fourth-mode-vii_5413904`, CAP-280 ticked): CAP-280 hardware-keyed state database. On the PC run
  `cargo test -p nexus-mesh --features tpm,sqlite-nx --test fourth_mode_vii_tpm_state_db -- --nocapture --test-threads=1`
  (same TPM as FM-PC-13; test key names `NEXUS-Mesh-fmpcvii3-a|b`) and archive the run. Expect 1 test `ok` and the printed
  image / sealed-key sizes. No GPU work in any of these checks.
- [ ] FM-PC-VII-1 (added 2026-12-08): on Windows, `cargo test -p nexus-store --features sqlite-nx --test
  fourth_mode_vii_profiles -- --nocapture`; archive the run. Checks crash recovery of a child process that aborts
  mid-transition on NTFS, key files (Windows has no 0600 mode: note the ACL of the created key files), and the
  printed rollback medians, SLA timings and reopen times on the PC.
- [ ] FM-PC-VII-2 (added 2026-12-08): start nexus-proxy with `NEXUS_SQLITE_NX=1` and the desktop app; open Runtime >
  Live telemetry > Database, index a folder through `/v1/nexus/db/twin/index` (or the twin tab), and check that
  `db.twin_sync` progress rises to the file count and ends as done, that the "Queries" quick filter shows hybrid
  queries, and that `nexus-runtime telemetry tail --source db` prints the same events. Archive the run.

## Fourth mode Domains I-II: slice swarms and sweeps (added 2026-12-07)

- [ ] FM-PC-7: on Windows, `cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps -- --test-threads=1`;
  archive the run. Checks atomic checkpoint rename over an existing file on NTFS, SQLite WAL cursor/ledger files,
  RAID-0 striping across two real drives (set the member paths to A: and another drive), and the SSE heatmap.
- [ ] FM-PC-8: 600-slice sweep migration between two machines or two runtime processes: start a 600 x 1B sweep
  (`/v1/nexus/sweeps/start`), step 75 times, export, set `NEXUS_SWEEP_TRUSTED_KEYS` on the second runtime to the
  first's key, import, finish; the certificate must equal a single-runtime run. Record bundle size (expect < 16 MB).
- [ ] FM-PC-9: hot core and Horizon-K on a real large model manifest: run `plan_hot_core` over the 671B DeepSeek
  `.nxm` tensor list on A: (read-only) and record pinned bytes vs the 140-280 MB band; no GPU work.

## Fourth mode hardware primitives (added 2026-12-08, docs/features/fourth-mode-hw-primitives.md)

- [ ] FM-PC-30: on Windows 11, `cargo test -p nexus-fm-sys -- --test-threads=1` and
  `cargo test -p nexus-runtime --test fourth_mode_domain_i_ii_finish -- --test-threads=1`. Expect:
  - the IoRing backend runs (`backend() == IoRing`);
  - FILE_FLAG_NO_BUFFERING opens succeed on the A: drive;
  - FileMapping attach from a second process works;
  - VirtualAlloc2 placeholders materialize.
  Archive the run.
- [ ] FM-PC-31: real sensors.
  - Log `nexus_fm_sys::sensors::read_system()` every second during a 10-minute CPU sweep on the PC.
  - On a laptop, also log it on battery.
  - Record the governor's sleep and width decisions and the peak temperature against 78 C.
- [ ] FM-PC-32: real NVMe numbers on A: for a 4 GiB weight file:
  - O_DIRECT vectored reads and the io_uring / IoRing arena throughput;
  - `.nxwarm` cold open time for the real hot trunk;
  - `/proc/self/io` write bytes during eviction (Linux VM).
- [ ] FM-PC-33 (GPU; owner said yes 2026-12-12; rules in docs/security/gpu-safety-rules.md). Use a commit at or after
  the one that adds `tests/fourth_mode_pcie_pc.rs`. Run in PowerShell from the repo, one test at a time, watching the display
  (any flicker or freeze = stop and report):
  ```
  $env:NEXUS_GPU_CELLS = "1"
  cargo test -p nexus-runtime --test fourth_mode_swarm_sweep_caps grid_781_webgpu_paging -- --ignored --test-threads=1 --nocapture
  cargo test -p nexus-runtime --test fourth_mode_deep_i_ii_caps gpu_coexec -- --ignored --test-threads=1 --nocapture
  cargo test -p nexus-runtime --test fourth_mode_pcie_pc -- --ignored --test-threads=1 --nocapture
  ```
  - `grid_781_webgpu_paging`: grid topic 11 (CAP-781..800), the ids tick from this run.
  - `deep_d1_t0..t4_gpu_coexec` and `deep_d2_t0..t4_gpu_coexec`: 10 tests, deep column 16 (CAP-1877+25n and
    2877+25n, 80 ids), the ids tick from this run.
  - `pc_cap021_placement_from_real_adapters`: placement on the real adapter list (listing only, no device).
  - `pc_cap022_valve_on_real_round_trip_latency`: the valve reads real GPU round-trip latency; it records p50, p95 and max.
  - `pc_topic9_waterfall_with_vram_l1`: waterfall cache with its L1 tier in a GPU storage buffer (real VRAM).
  The last three confirm ids that are already ticked on stand-ins (CAP-021, 022, 741..760). They add no ticks.
  Archive the run with `history_test.py run --machine pc`, then run `fourth_mode_cap_evidence.py --run <run>` in the cloud.
- [ ] FM-PC-35: CAP-057 on two real LAN machines: run `plan_lan_partition` + `serve_export` / `fetch_export` between
  the PC and a second machine, compare the merged ledger root with a single-machine sweep, record the bytes on the wire.
- [ ] FM-PC-34: hardware-key tenant isolation (grid B CAP-909..916) against the PC's TPM 2.0 / Windows CNG key
  storage provider.

## Fourth mode Domain VI: private knowledge mesh (added 2026-12-07)

- [ ] FM-PC-11 (knowledge mesh, added 2026-12-07): `cargo test -p nexus-mesh --test fourth_mode_cap_contracts` and
      the runtime test `cap537_538_mesh_and_skills_api_over_http` on Windows (expect all pass; cloud run in the
      CHANGELOG entry "Fourth mode: private knowledge mesh"). Check that `identity.pk8`, `master.key` and `mesh.db`
      under `A:\nexus-tests\mesh\` are readable only by the owner's account (Windows has no 0600: confirm the
      folder ACL inherits from the user profile, or note it). Time `brain-export` (PBKDF2 600 000 iterations) in a
      release build. No GPU, no network listener.
- [ ] FM-PC-11b (knowledge mesh, added 2026-12-08, CAP-215): desktop Runtime > **Shared skills** (was Publish preview) in Electron and Tauri: pick a `.nxskill` made with `POST /v1/nexus/skills/export`, check every claim/row/tag is listed, the Approve button stays off until the box is ticked and the digest prefix typed, the native confirmation appears, and "Save approval" writes a file `nexus-mesh` publish accepts. Also `nexus-mesh preview-skill` / `approve-skill` on Windows.
- [ ] FM-PC-12 (optional, needs a second machine on the LAN): two nodes with one CA; `export-bundle` on one,
      `import-bundle` on the other from a USB stick; then a CA-signed `revoke` that travels in the next bundle.
      Added 2026-12-08: also `cargo test -p nexus-mesh --test fourth_mode_mesh_net_caps` on Windows (loopback
      Noise_IK), and if a second machine is on the LAN, a `transport.kind = "noise_ik"` link between them
      (allow the port in Windows Firewall for the private profile only).
- [x] FM-PC-13 (CAP-236, Windows only; first run 2026-12-12 FAILED closed with `tpm_rsa3072_unsupported`, run
      `2026-12-12_131532Z_mesh_001c0d2`: this firmware TPM refuses RSA-3072. Rebuilt 2026-12-12 as ECDH P-384 (fallback
      P-256) + HKDF-SHA-384 + AES-256-GCM key wrapping, compile-checked for Windows in the cloud). Rerun, from an A: worktree:
      1. `cargo test -p nexus-mesh --features tpm --lib hwkey -- --nocapture --test-threads=1`: expect 4 passed, including
         `real_tpm_seal_unseal_round_trip`, which prints `FM-PC-13: curve P384|P256, kdf Raw|Concat, blob N B` (record it).
      2. `cargo build -p nexus-mesh --features tpm --bin nexus-mesh`, then a node folder `A:\nexus-tests\mesh-tpm\a` with a
         valid `nexus-mesh.toml` (the annotated example in `docs/configuration/nexus-mesh-toml.md`, `enabled = true`,
         `[node] key_protection = "tpm"`, `label = "fmpc13"`). Open: `nexus-mesh status --dir A:\nexus-tests\mesh-tpm\a`
         creates `master.key.tpm` (record its SHA-256 with `Get-FileHash`).
      3. Reopen: run `status` again; it must succeed and `master.key.tpm` must have the same SHA-256 (no reseal).
      4. Copy: copy the folder to `...\mesh-tpm\b` and change only `label` to `fmpc13-copy` (a different TPM key stands in
         for a second PC, which we do not have): `status` must fail with `error: tpm_unseal`. Also put back `label =
         "fmpc13"` in `b` and confirm it opens (same TPM key), which shows the refusal came from the key, not the file.
      5. Optional clean-up of the test keys (owner's choice): `certutil -csp "Microsoft Platform Crypto Provider" -key`
         lists them (`NEXUS-Mesh-fmpc13*`, `NEXUS-Mesh-fmpc13-a/b-ecdh*`); `-delkey <name>` removes one.
      If `Get-Tpm` shows no TPM, record `hardware_key_unavailable`. Code: `crates/nexus-mesh/src/hwkey.rs`.
      Result 2026-12-12: PASS (run `2026-12-12_132813Z_mesh_561ffa6`): P-384, raw KDF,
      196 B blob. Evidence for the FM-V tick (lib tests cannot tick): FM-PC-13b below.
- [x] FM-PC-13b (added 2026-12-12, CAP-236 tick evidence, ~1 min, TPM only): `cargo test -p nexus-mesh --features tpm --test
      fourth_mode_mesh_tpm -- --nocapture --test-threads=1` (1 test). Archive it with `--area fourth-mode-caps`. Done 2026-12-12: run `2026-12-12_133525Z_fourth-mode-caps_b8e8264` (1/1 ok, CAP-236 ticked).
- [x] FM-PC-VI-14 (added 2026-12-12, CAP-225 zk branch): on Windows, `cargo test --release -p nexus-mesh --features zk
      --test fourth_mode_mesh_zk` (Groth16 setup ~25 s, prove ~2 s, verify a few ms in the cloud). CPU only, no GPU.
- [x] FM-PC-VI-15 (added 2026-12-12): Domain VI deep-grid column 16 (WebGPU / Vulkan host-visible buffer
      co-execution), the 40 ids CAP-6861 + 200*topic + 25*(copy-1) + 16 = 6877 6902 6927 6952 6977 7002 7027 7052 7077 7102 7127 7152 7177 7202 7227 7252 7277 7302 7327 7352 7377 7402 7427 7452 7477 7502 7527 7552 7577 7602 7627 7652 7677 7702 7727 7752 7777 7802 7827 7852.
      Owner said yes 2026-12-12. Tests written (`deep_vi_gpu_*`, 5 tests x 8 copies, `#[ignore]`d) on the shared
      `fourth_mode_gpu_coexec` module; run from the A: worktree under the GPU safety rules
      (`docs/security/gpu-safety-rules.md`, pick a non-display adapter with `NEXUS_GPU_ADAPTER` if there is one):
      `set NEXUS_GPU_CELLS=1` then `cargo test -p nexus-runtime --test fourth_mode_mesh_deep deep_vi_gpu -- --ignored --test-threads=1`.

## Fourth mode Domains IX–X (added 2026-12-07)

Numbered from 20 so parallel fourth mode threads do not collide.

- [ ] FM-PC-20: on Windows, `cargo test -p nexus-runtime --test fourth_mode_ix_x_contracts`,
  `cargo test -p nexus-airlock --test fourth_mode_cap_contracts` and `cargo test -p nexus-proxy --test
  fourth_mode_cap_contracts -- --test-threads=1`; archive the run. Checks ring ECDSA P-256, BLAKE3 (pure build), the
  bundled SQLite EXPLAIN trap, timezone / cron arithmetic and CBOR frames on x86-64 Windows. No GPU.
- [ ] FM-PC-21: start `nexus-runtime` on the PC with a management token and call `POST /v1/nexus/contracts/trap`,
  `/contracts/trap/invoke`, `/verify/proof` and `GET /v1/nexus/verify/key` from PowerShell (`Invoke-RestMethod`);
  confirm 401 without the token. Note for later: the oracle signing key is per process (not persisted yet).
- [ ] FM-PC-IX-1 (added 2026-12-08): on Windows, run every IX-X test file of the evidence list
  (`fourth_mode_ix_x_{contracts,close,ephemeral,hoare,slices,profiles}`) plus, in release with
  `NEXUS_REAL_MODELS=A:\nexus-tests\fm-ix-x\models`, `fourth_mode_ix_x_real` (fetch the three pinned models with
  `scripts/real/fetch_models.py` onto A: first). Archive the run. Checks the CDCL solver, the safetensors NLI loader,
  the journal fsync path and the real-model tests on x86-64 Windows.
- [ ] FM-PC-IX-2: CAP-340 at the scale the title names: a large expert (the 671B DeepSeek .nxm on A:, or the largest
  model that shares a tokenizer with a small one) against a small amateur, `contrastive_generate` 32 tokens; record
  tokens/s and peak RAM. The cloud test used a 1.5B / 0.5B Qwen pair only.
- [ ] FM-PC-IX-3: CAP-358 click-through in NEXUS Desktop: pick a direct (runtime) model, tick "Confidence colours",
  ask it to quote a pasted paragraph and to invent something; check green on the quote, yellow / red elsewhere, the
  legend percentages, the dotted / wavy underlines (colour is not the only cue) and that an Ollama model hides the
  checkbox. Screenshot to the run folder.
- [ ] FM-PC-IX-4: CAP-396 on the PC: `cargo test --release -p nexus-zk-audit --test fourth_mode_zk_disclosure`;
  record setup / prove / verify seconds for 512 bytes and one 4 KiB file (the size cap). CPU only, no GPU.
- [ ] FM-PC-IX-5: Windows has no `mlock` path for the profile journal savepoint buffers (`VirtualLock` is not called);
  confirm the journal tests pass and note the gap in the run.
- [ ] FM-PC-IX-6: deep grids column 16 (WebGPU / Vulkan co-execution) for Domains IX-X: the 80 ids CAP-`base+16`
  (base = 9861 + topic*200 + (copy-1)*25 for IX, 10861 + ... for X) need a GPU path on the owner's PC with the
  GPU safety rules (bounded kernels, opt-in); nothing is built for it yet. Also run
  `cargo test -p nexus-runtime --test fourth_mode_ix_x_deep -- --test-threads=1` on Windows (column 2 uses IoRing).

## Fourth mode Domains III–V: backbones, self-growth, assimilation (added 2026-12-07)

CPU only, no GPU. Page: `docs/features/fourth-mode-backbones-growth-assimilation.md`.

- [ ] FM-PC-III-1: on Windows, `cargo test -p nexus-runtime --test fourth_mode_iii_v_caps -- --test-threads=1`;
  archive the run and compare with `HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b` (102 pass). Checks f32 numerics of NSA, MLA,
  mLSTM, YaRN and the DFA masks on MSVC x86-64.
- [ ] FM-PC-IV-1: in the same run, confirm the SQLite ledger round-trip (CAP-124) and the double-buffer
  promotion test (CAP-150, 4 reader threads) pass on Windows; run CAP-150 10 times
  (`cargo test ... cap150 -- --test-threads=1` in a loop) to check it is not flaky under the Windows scheduler.
- [ ] FM-PC-V-1: point `discover_and_verify_ollama` at the real Ollama store on the PC (read-only, e.g. via a
  small `cargo test -- --ignored` harness or a scratch binary) and record how many manifests verify and how long
  hashing takes; write nothing outside `A:\nexus-tests\fmv\`.

- [ ] FM-PC-III-2 (2026-12-08): on Windows, `cargo test -p nexus-runtime --test fourth_mode_iii_v_caps cap142`
  passes, then unplug AC on a laptop (or note "desktop, AC only") and touch the mouse while a
  `ConsolidationScheduler` with `SystemPowerProbe` runs; record that it pauses. CPU only.
- [ ] FM-PC-III-3 (2026-12-08, CAP-114): desktop Runtime > Neural firing: Start capture, chat with a real local
  dense model loaded in the runtime, and record a short screen capture of the 3D view (points appear per layer,
  fade, turn smoothly, no stutter on the display GPU; canvas 2D only, no GPU compute). Stop capture and check that
  tokens per second return to the capture-off value. Note any MoE model shows nothing (documented limit).
- [ ] FM-PC-V-2 (2026-12-08): real pull: `pull_and_transcode` of a small HF safetensors file (e.g. a 100M
  model) and an Ollama blob into `A:\nexus-tests\fmv\pull\` with the pinned SHA-256; record bytes, time and
  peak memory; delete the outputs afterwards.
- [ ] FM-PC-V-3 (2026-12-08): run the built-in capability scorecard against a real local model and stamp its
  `.nxm`; record per-category scores.
- [ ] FM-PC-V-4 (2026-12-08): CAP-200 on Windows: serve a projection with `serve_projections` on loopback and
  open it with a Range-capable client; WinFsp mount is optional (record "not installed" if absent).

## Fourth mode Domains XII–XIII: world state and software agents (added 2026-12-07)

CPU only, no GPU. Page: `docs/features/fourth-mode-world-state-and-software-agents.md`. Work under `A:\nexus-tests\fmv\`.

- [ ] FM-PC-XII-1: on Windows, `cargo test -p nexus-runtime --test fourth_mode_xii_xiii_contracts --test
  fourth_mode_xii_xiii_profiles -- --test-threads=1`; archive the run and compare with
  `HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f` (61 of 62 expected: CAP-499 is Linux-only and is
  compiled out on Windows). Checks DPI rounding (CAP-471), float canonicalisation and savepoint rename on NTFS.
- [ ] FM-PC-XIII-1: in the same run, confirm CAP-489 (`git bisect` in temporary worktrees) and CAP-490 (atomic
  two-crate refactor with `cargo check --offline`) pass with Git for Windows; note the time each takes.
- [ ] FM-PC-XII-2: camera / microphone interlock (CAP-465, added 2026-12-08). With a webcam attached, open it in
  the Windows Camera app and confirm the physical LED and the Windows privacy indicator light; then run
  `cargo test -p nexus-runtime --test fourth_mode_xii_xiii_more -- --test-threads=1` and note that every test passes
  (the scratch-crate tests CAP-503/504/506 need `cargo` on PATH and take a few minutes). Record whether the LED
  turned on every time the indicator did. No capture is stored.
- [ ] FM-PC-XII-3: CAP-470 GPU texture-to-tensor + SEG 6 patch projection (built 2026-12-12 with the owner's GPU yes,
  `crates/nexus-runtime/src/fourth_mode_gpu_texture.rs`). Run `xii_cap470_gpu_texture_to_tensor` (command in
  FM-PC-XII-6). Pass = `... ok`, and the stderr lines name the adapter and the ms per frame (record them). The
  display must stay responsive. If it stutters, stop the run and record it as `fail`.
- [ ] FM-PC-XII-4: extended XII topic 7 (CAP-1638, 1646, 1654, 1662, 1670, 1678, 1686, 1694, 1702; tests
  `xii_ext_t7_q0..q8_*`) and deep topic 4 (CAP-13661..13860 minus the 8 column-16 cells; tests
  `xii_deep_t4_pty_gpu_copy1..8`) are built (2026-12-12) as `#[ignore]`d GPU tests. Run them with FM-PC-XII-6.
  Not built: Linux DMA-BUF fd / Windows DXGI shared-handle import of OS surfaces (no portable wgpu API). See
  `docs/features/fourth-mode-gpu-texture-tensor.md` section 6. The lead decides whether those rows tick on the
  texture path.
- [ ] FM-PC-XII-5: deep-grid column 16 (WebGPU / Vulkan host-visible buffer co-execution) for Domain XII deep topics
  0-4: 40 ids CAP-12877+25n (n = 0..39). Built 2026-12-12 as `#[ignore]`d tests `xii_gpu_col16_t0..t4_*` in
  `crates/nexus-runtime/tests/fourth_mode_xii_xiii_deep.rs`, on the shared `fourth_mode_gpu_coexec::check_gpu_coexec`.
  On the PC: `$env:NEXUS_GPU_CELLS="1"; cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep -- --include-ignored xii_gpu_col16 --test-threads=1`.
  Expect 5 tests `ok`. Only the 32 cells of topics 0-3 tick. Topic 4's 8 cells stay open with the other DMA-BUF-titled rows (lead's ruling 2026-12-12).
- [ ] FM-PC-XII-6: the Domain XII GPU test commands (owner's PC, on the A: drive checkout, PowerShell):
  `$env:NEXUS_GPU_CELLS="1"; cargo test -p nexus-runtime --test fourth_mode_xii_xiii_profiles -- --include-ignored xii_cap470 xii_ext_t7`
  then `cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep -- --include-ignored xii_deep_t4`. Optional
  `$env:NEXUS_GPU_ADAPTER="<index or name>"` picks the GPU. Archive both logs with
  `python scripts/history_test.py run --area fourth-mode-caps ...`, then `scripts/fourth_mode_cap_evidence.py --run <run>`.
  Expect 1 + 9 + 8 tests `ok`. These are engineering checks: by the lead's ruling (2026-12-12) their 210 DMA-BUF-titled ids are claimed only by the Linux DMA-BUF tests (FM-PC-XII-7).
- [ ] FM-PC-XII-7 (LINUX SERVER, not the Windows PC): true DMA-BUF import (`crates/nexus-runtime/src/fourth_mode_dmabuf.rs`,
  added 2026-12-12). Needs Linux with a HARDWARE Vulkan GPU exposing `VK_EXT_external_memory_dma_buf` and
  `VK_KHR_external_memory_fd` (check: `vulkaninfo | grep -i dma_buf`). Run on a checkout of main, NOT with
  `NEXUS_DMABUF_ALLOW_SOFTWARE`:
  `NEXUS_GPU_CELLS=1 cargo test -p nexus-runtime --test fourth_mode_xii_xiii_profiles -- --include-ignored --test-threads=1 dmabuf`
  then `NEXUS_GPU_CELLS=1 cargo test -p nexus-runtime --test fourth_mode_xii_xiii_deep -- --include-ignored --test-threads=1 dmabuf`.
  Expect 10 + 9 tests `ok`. They claim the 210 DMA-BUF-titled ids (CAP-470, 1638..1702 step 8, 13661..13860). Archive with
  `history_test.py run --machine other`, then `fourth_mode_cap_evidence.py --run <run>`. Cloud self-check on llvmpipe passed
  (run `2026-12-12_131510Z_fourth-mode-caps_a5048f0`, not evidence).
- [ ] FM-PC-XIII-2 (optional): run the static auditors over the real nexus-engine tree with a small scratch binary
  (`audit_alloc_arithmetic`, `audit_toctou`, `redos_findings`, `audit_crypto_misuse`) and record the finding counts
  and false positives seen; write nothing outside `A:\nexus-tests\fmv\`.

## Desktop `.dbrt` conversion and category database (added 2026-12-07)

Thread "Add .dbrt database model format to desktop"; feature pages `features/catdb-context.md` and
`features/dbrt-container.md` section 4. No GPU.

- [ ] DBC-PC-1: on Windows, `cargo test -p nexus-catdb` and `cargo test -p nexus-runtime --test
  convert_dbrt_catdb_http --test dbrt_load`; archive the run. Checks bundled SQLite FTS5/JSON1, the 0600/0700
  mode code paths being skipped cleanly on Windows, and staging + rename on NTFS (A: drive).
- [ ] DBC-PC-2: build the Tauri shell (`claude-rust/src-tauri`, not buildable in the cloud: no GTK) and click through
  Model Workshop › Convert with a real GGUF on A:: Output ".dbrt database runtime", then repack the `.dbrt` to
  `.nexus` and to `.nxm`; chat with the `.dbrt` model; Browse files shows `*.dbrt`.
- [ ] DBC-PC-3: Model Workshop › Category database: turn on (native confirmation appears and is audited), create a
  database bound to a real model, teach 3+ categories, "Try a prompt", forget a passage, then chat with the bound
  model with "Use with bound models automatically" on and confirm the answer uses the taught facts.
- [ ] DBC-PC-4: research cache from the desktop: look up a link (missing), store a page for it, look up the same link
  with a different spelling (`HTTPS://`, `utm_` parameters, `#fragment`) and confirm `fresh`.
## `.dbrt` store and architecture (added 2026-12-08)

Plan `roadmap/DBRT-ARCHITECTURE-PLAN.md`, results `research/dbrt-store-benchmark.md`. CPU and disk only, no GPU.

- [ ] DBA-PC-1: on A:, run `scripts/dbrt_store_bench.py` at `--scale 64` (about 1.5 M passages) for the embedded
  engines, then a store larger than the PC's free RAM (for example a Wikipedia dump split into categories) for
  `sqlite-fts5-partitioned`, `tantivy` and `mmap-extents`: confirm query RAM stays flat and record cold first-query
  times from the A: drive. Archive the runs.
- [ ] DBA-PC-2 (needs DBA-1): chat-quality check of routed context with a real local model: the same 50 questions
  with catdb off, routed and gated; archive answers and scores (`DBA-13`).
## P2P-AI restructure (NR) checks (added 2026-12-07)

Run in the P2P-AI repository (Go gateway, Go node, directory); source of truth: P2P-AI
`docs/restructure/NEXUS-NODES-RESTRUCTURE.md` section 3a. Archive each in P2P-AI `HistoryTest/` with `--machine pc`.

| Id | Check | Steps |
|---|---|---|
| NR-7 / NR-8 | Dual-engine volunteer on real hardware | Go node with Ollama + `nexus_runtime_url` (native lane) on one machine; send heavy and light chat jobs through a local gateway with `GATEWAY_ENGINE_ROUTING=auto`; a tools-only node pairs with a run's home shard |
| NR-14 | Real shadow trace | `GATEWAY_ENGINE_ROUTING=shadow` + `GATEWAY_ENGINE_SHADOW_FILE` on a short real workload; then `engine-replay` on that file (held-out EV-1) |
| NR-15 | Fit routing with real speeds | `nexus-fit --eta 0.2 --json` on the PC's models into node `fit_report`; gateway `GATEWAY_FIT_ROUTING=on`; check `GET /v1/admin/fit` moves to `measured` after 3 jobs. Then a signed card: `nexus-runtime bench ... --json` x3, `nexus-fit --card measured ... --sign`, node `fit_signed_cards`, gateway `GATEWAY_FIT_CARD_KEYS=<signer key>`; the view shows `source: signed` |
| NR-18 | Operator sign-in with a passkey | desktop sign-in with Windows Hello, consent to `operate`; gateway `GATEWAY_DISCOVERY_OPERATOR=on` publishing to a local directory with `DIRECTORY_OPERATOR=on`; a second gateway beyond the cap gets `operator_limit` |
| P2P-AI desktop shell | serde_json 1.0.157 build check | `cd P2P-AI-Desktop/app/src-tauri && cargo check --locked` (the cloud lacks the GTK/WebKit libraries; added 2026-12-08 after the RUSTSEC-2026-0649/0650 update) |
| NR-21a | Desktop tool share end to end (N6) | gateway `GATEWAY_TOOL_SHARES=on`; NEXUS Desktop Phase 10 shares one real local MCP tool (readonly) and one write tool into a project; a second key's agent run with `tool_shares` calls both; the write call waits for the run owner, then for the sharer; Stop ends the share and the run gets `share_ended` (P2P-AI `docs/features/tool-shares.md`) |
| NR-21b | Two-machine `.nxm` slice plan | two machines (PC + a second box or a Linux VM) each with a stage worker on the same `.nxm` and node `nxm_slices`; gateway `GATEWAY_PLAN_KEY_FILE` + `GATEWAY_NXM_PLANS=on`; `POST /v1/admin/plans/auto` names both; hand `plan_b64` to the head worker and generate (P2P-AI `docs/features/nxm-auto-plans.md`) |
| NR-19 | Not on the PC | first real Cloudflare failover run is on the owner's Linux server (P2P-AI-Private `docs/master-failsafe.md` section 4 step 6) |
## Fourth mode Domain VIII MCP-NX (added 2026-12-07)

Ids carry the domain number (FM-PC-VIII-n) so parallel fourth mode threads do not collide.

- [ ] FM-PC-VIII-1: on Windows, `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_caps -- --test-threads=1`;
  archive the run. The Unix-only tests (CAP-300 streaming, CAP-304 supervisor, the `env` child in CAP-287, the
  symlink case in CAP-301) are skipped there by `cfg(unix)`; everything else (frames, pins, gate, Ed25519 receipts,
  HMAC approvals, SQLite ledger, overlay commit with NTFS renames, admission over loopback) must pass. No GPU.
- [ ] FM-PC-VIII-2: CAP-314 on Windows: start `cmd /c "start /b ping -n 60 127.0.0.1 & ping -n 60 127.0.0.1"` through
  `mcp_nx::proc::run_with_timeout` with a 1 s timeout (small Rust test or `cargo test` scratch), then check with
  `tasklist` that no `ping.exe` is left. Since 2026-12-08 Windows uses a Job Object (`mcp_nx::job_windows`,
  `KILL_ON_JOB_CLOSE`, child created suspended and resumed inside the job); this check is that Job Object's first
  real run (FM-PC-VIII-4 below has the exact steps).
- [ ] FM-PC-VIII-3: CAP-300/304 on Windows: same as the Unix tests with `cmd /c` scripts (stream lines, sentinel
  abort on line 10, supervisor respawn of a crashing worker). Record timings; no tick change unless they pass.
- [ ] FM-PC-VIII-4 (added 2026-12-08): CAP-314 Job Object. On Windows run
  `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps -- --test-threads=1` (the Unix-only process-group test
  is skipped by `cfg(unix)`), then the FM-PC-VIII-2 `ping` tree through `proc::run_with_timeout` with a 1 s timeout:
  `tasklist /FI "IMAGENAME eq ping.exe"` must show none. Also start a tool that spawns `cmd /c start /b ping -n 60
  127.0.0.1` and kill only the parent from Task Manager: the job must take the grandchild down. Archive the run.
- [ ] FM-PC-VIII-5 (added 2026-12-08): desktop cards and macros (CAP-292, CAP-320) in the real NEXUS Desktop on
  Windows with Node 20+: `cd claude-ui && npm ci --ignore-scripts && npm test`; then in the app run `fs:read_file`
  with *Record into a macro* on, run a second tool with a value copied from the first result, save it in Workflows ›
  Macros with one parameter, and press Run with a new value: both steps run, the graph turns green, a privileged step
  shows the native confirm. Screenshot the graph and the diff/table cards. No GPU.
- [ ] FM-PC-VIII-6 (added 2026-12-08): CAP-306 browser broker on Windows is not supported (the DevTools pipe uses
  Unix fds; `BrowserSession::launch` returns an error there). Confirm the error is clean, and on WSL or Linux with
  Chromium run `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps cap306 -- --test-threads=1` as a
  normal user (the Chromium sandbox stays on; `--no-sandbox` is only used when the test runs as root).
- [ ] FM-PC-VIII-7 (added 2026-12-08): deep-grid column 16 (WebGPU), the 40 rows CAP-8861..9860 with column 16
  (5 MCP-NX topics x 8 copies). The shared harness has no WebGPU check yet; once the III-V thread adds it, run
  `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_deep_grid -- --test-threads=1` on the owner's PC with the
  owner's yes (GPU rule: bounded submissions under the 2 s TDR, `gpu_safety` only, never the display GPU without opt-in).

- [ ] ARX-PC-1 (added 2026-12-08): live test of the arm's-length ARTEX adapter against a REAL,
  developer-run ARTEX (needs the external AGPL tool, so it only runs on the owner's PC, not the
  cloud). Install ARTEX per its own docs, start it on loopback, then with `NEXUS_ARTEX=1` +
  `NEXUS_ARTEX_ENDPOINT`/`NEXUS_ARTEX_TOKEN`/`NEXUS_ARTEX_AUTHORIZED` set, run `nexus-artex status`,
  `nexus-artex health`, create a tiny engagement scoped ONLY to a target you own/are authorized for,
  and `nexus-artex findings`. Confirm the proxy route `/v1/nexus/artex/status` answers and that it
  is `404 artex_off` without `NEXUS_ARTEX=1`. Authorized targets only; ARTEX owns the approval gate.
  No GPU. Keep the token out of any screenshot/log.

## Mirage vision (MRG, added 2026-12-08)

Feature page `docs/features/mirage-vision.md`. CPU only, no GPU. Model folder: `Cactus-Compute/mirage` at revision
`3d03cee88c0acbe4e71b94b567ab14e6e55f40c9` on A: (config.json, mirage.safetensors, mirage.cact).

| Id | Check | How |
|---|---|---|
| PC-MRG-1 | Official engine side by side | in a fresh venv on A: `pip install cactus-compute==4.3.1` (pip-audit it first); `NEXUS_MIRAGE_PYTHON=<venv python> nexus-mirage describe --model <dir> --image <pic> --engine both` on synth1.png, gray.png and COCO 231049; then `scripts/research/mirage/compare_native.py` on the native and official parts. Archive both answers (this replaces the browser-sandbox reference). Since 2026-12-12 NEXUS forces `CACTUS_TELEMETRY=0` / `DO_NOT_TRACK=1` for the child; also confirm no outbound connection to the vendor's telemetry host during the run Pictures: `scripts/research/mirage/fixtures/` (synth1.png, gray.png, official answers; added 2026-12-21). **Status 2026-12-21: native half PASS-equal** (synth1 6/6, gray 2/3, COCO 5/9 strict, same as cloud; runs `2026-12-21_110619Z_runtime-mirage_1ffd14d`, `2026-12-21_120409Z_runtime-mirage_3813f96`); official engine still blocked by the PC permission check, waiting on the owner **Official half DONE 2026-12-21** (run `2026-12-21_192433Z_runtime-mirage_e3a94e3`): synth 5/6 vs PC engine (6/6 vs browser build; builds disagree on "24 HOURS"), grey 2/3, COCO 5/9; no telemetry connection seen. NEXUS now runs the child with `HF_HUB_OFFLINE=1` (main after 2026-12-21); optional recheck: `describe --engine both` still works offline after the first fetch Offline recheck PASS (run `2026-12-21_200057Z_runtime-mirage_212d255`) |
| PC-MRG-2 | Windows build + timing | `cargo build --release -p nexus-runtime --bin nexus-mirage`; `describe` timing (encode_ms/read_ms) and `verify-cact` (expect match_fraction >= 0.9999) **Status: PASS 2026-12-12** (run `2026-12-12_134431Z_runtime-mirage_b8e8264`) |
| PC-MRG-3 | Real camera pictures | 5 own photos with signs/labels (no faces or private documents); native vs official; note misses **PARTIAL 2026-12-21** (run `2026-12-21_193944Z_runtime-mirage_961fb4a`, 5 owner screenshots, pictures kept on the PC): strict 14/70; object boxes IoU>=0.5 31/39, text boxes 23/31; NEXUS 109 objects vs official 39 (official 5-9 per picture). Follow-up PC-MRG-7 |
| PC-MRG-4 | MRG-6 pole/tree gap | if PC-MRG-1 shows the same gap on COCO 231049, dump the official package's intermediate tensors if it exposes them; otherwise record the gap **DONE 2026-12-21** (run `2026-12-21_192433Z_runtime-mirage_e3a94e3`): gap present with the real package too (pole IoU 0.08); no intermediate tensors exposed, gap recorded |
| PC-MRG-5 | CQ3 elastic copies on a real MoE (MRG-R1, added 2026-12-12) | Granite 4 Tiny or any Q4_K_M MoE on A: (since 2026-12-12, main after 89d7810d, `bits=3` also copies Q4_K/Q6_K experts; load with `NEXUS_KQUANT_NATIVE=1` so experts stay file-backed). `bits=2` and `bits=4` still need a Q4_0/Q8_0 MoE, so on Q4_K_M compare `bits=3` against no elastic at the same RAM, or convert one MoE to Q4_0: NNS-9 harness with `NEXUS_NNS_ELASTIC=budget=<GiB>,bits=2` vs `bits=3` at the same budget; perplexity and tok/s; if bits=3 wins on both quality and acceptable speed, propose making it the default for Q4_0 experts **Status: DONE 2026-12-21** (run `2026-12-21_110642Z_runtime-elastic-moe_1ffd14d`): Q4_0 ppl off 7.004 / Q2A 7.332 / CQ3 7.046, 140 / 811 / 351 ms per token, so CQ3 is now the default for Q4_0 experts (main after 2026-12-21). Follow-up DONE 2026-12-21 (run `2026-12-21_120410Z_runtime-elastic-moe_3813f96`): Q8_0 `bits=4` 6.874 / 355 ms vs `bits=3` 7.037 / 330 ms, so Q8_0 keeps Q4_0 copies; Q4_0 reverse-order repeat CQ3 9.836 / 230 ms vs Q2A 9.949 / 691 ms |
| PC-MRG-6 | HTTP route on Windows (added 2026-12-12) | `nexus-runtime serve` with a `mirage` folder in `--models-dir`; `scripts/research/mirage/route_check.sh` from Git Bash (or the same requests with curl.exe); then with `NEXUS_MIRAGE_OFFICIAL=1` and the PC-MRG-1 venv, `engine: both` returns both answers **Status: native half PASS 9/9 2026-12-12** (run `2026-12-12_134436Z_runtime-mirage_b8e8264`); official half waits on the owner **Official half PASS 9/9 2026-12-21** (run `2026-12-21_192433Z_runtime-mirage_e3a94e3-2`); the last check was loose then, now strict: rerun with `EXPECT_OFFICIAL=ok` to confirm Strict recheck PASS 9/9 with `EXPECT_OFFICIAL=ok` (run `2026-12-21_200057Z_runtime-mirage_212d255`) |
| PC-MRG-7 | Why official returns fewer objects (added 2026-12-21) | On two of the PC-MRG-3 screenshots, run the official engine with its defaults and again with `max_objects=64` and `nms` set to each value the package accepts (via `nexus-mirage describe --engine official` with a small Python call, or `cactus.describe(img, max_objects=64)` directly in the venv, offline). Record the object count and scores each time. If the count rises to NEXUS's count, the official default caps or suppresses; record the default value so NEXUS can copy it. If not, the official decoder drops objects it cannot name (no change possible natively). Keep pictures on the PC **DONE 2026-12-21** (run `2026-12-21_200047Z_runtime-mirage_212d255`): not a cap or NMS (counts unchanged at max_objects=64, nms true/false); conf shifts counts but not in step with reported scores, so the official engine filters on another score (likely its decoder). No NEXUS change; known difference |

## Site learning (SL, added 2026-12-08)

Feature page `docs/features/site-learning.md`. CPU and network only, no GPU. Outputs under `A:\nexus-tests\sitelearn\`.

| Id | Check | How |
|---|---|---|
| SL-PC-1 | Windows build + tests | `cargo test -p nexus-sitelearn` and `cargo test -p nexus-runtime --test sitelearn_http`; archive. Checks the 0600 code path being skipped cleanly and SQLite WAL on NTFS |
| SL-PC-2 | Live GitHub repository (cloud proxy blocks github.com) | `nexus-sitelearn --dir A:\nexus-tests\sitelearn learn https://github.com/<public repo> --catdb code --by pc-pass --max-pages 30` with `sitelearn.json` `{"enabled": true}` (no proxy keys); `run` until `idle`; check categories `web/github-com/<owner>-<repo>/<folder>`, that no `/commits`, `/blame`, `/issues` pages were fetched, and that a second `learn` answers `already_learned`. Archive the status and pages output |
| SL-PC-3 | Background updater in the runtime | runtime online + catdb on + sitelearn on with `tick_secs: 30`; learn a small docs folder; leave it 15 minutes; confirm in the runtime log that requests are spread (no burst) and that the hourly usage in `GET /v1/nexus/catdb/sites` matches |
| SL-PC-2b | Rerun of SL-PC-2 after the 2026-12-12 fixes | Same as SL-PC-2 on a build with `src/github.rs`: pages spread over `web/github-com/<owner>-<repo>/<folder>` categories, no `community` / `custom-properties` / `insights` pages, and `icacls` on the data folder, its `.catdb` / `.ledger` files and an exported `.dbrt` shows only the owner (plus SYSTEM/Administrators privilege access) |
| SL-PC-4 | Own-network SSRF refusal | `learn http://<router LAN address>/` and `https://localhost/` must answer `private_address` / `host_denied` with no request in the router log |
| SL-PC-5 | Bundle exchange PC ↔ cloud (SL-7) | On the PC after SL-PC-2: `nexus-sitelearn --dir A:\nexus-tests\sitelearn key` and `export <site> --out A:\nexus-tests\sitelearn\repo.bundle.json`; hand the file to a cloud thread, which lists the PC key in `trusted_bundle_keys`, imports it and checks `already_learned` with zero requests. Also check the key file ACL on NTFS (owner only) |
| SL-PC-6 **(passed 2026-12-22)** | Live sitemap site on the owner's network (SL-3) | Learn a public docs site that has a sitemap; on a forced refresh (`set-refresh <site> --days 1` and next day) check `skipped_by_lastmod` > 0 in the tick output and `changes <site>` |
| SL-PC-7 | Desktop Learned sites card click-through (SL-1) | NEXUS Desktop with the runtime: Model Workshop › Category database on, create `research`; in Learned sites turn on (native confirmation appears), paste a docs link, **Check** (scope shown, nothing read), **Learn this site**; watch progress and next refresh; open details (pages, changes), save a 7-day window, pause/resume, forget. Screenshot each state; confirm page titles render as plain text |
| SL-PC-8 | Swarm site sharing PC <-> cloud (SL-7b) | Both nodes: swarm consent + `share_sites: true`; node B lists node A's key (`nexus-sitelearn key`) in `trusted_bundle_keys` and sets `swarm_import_catdb`. Learn a docs site on A; within a few ticks B shows it with "shared by a peer" and answers `already_learned` for the same link. Forget on A, check the bundle is withdrawn |
| SL-PC-9 | Agent tool through the MCP gateway (SL-2) | Register `nexus-sitelearn mcp --allow-learn --requester agent` in `NEXUS_MCP_SERVERS`, `learn_site` in `NEXUS_MCP_APPROVAL_TOOLS` and `NEXUS_ALLOW_WRITE_TOOLS`; run the `nexus` agent with `--tools` and ask it to learn a docs link; approve once, refuse once; check the site queues only after the yes and `site_status` reports it |
| SL-PC-10 | Headless rendering design check (SL-10) | On the PC only: confirm a non-root, sandboxed Chromium can run behind a local filtering proxy before any code is written; record whether the sandbox starts without `--no-sandbox` |
| SL-PC-11 | `.dbrt` export of a real learned site (SL-9) | After SL-PC-2/6, `nexus-sitelearn export-dbrt <site> --out A:\nexus-tests\sitelearn\site.dbrt`; open it with arena `python -m dbrt` / `Runtime` and classify a few questions about the site |

## Experience memory (LRN, added 2026-12-09)

Feature page: [experience-memory](../features/experience-memory.md). All cloud tests pass (run
`2026-12-09_044404Z_catdb_e7bf6fc`); these need a real model, real logs or the person.

| ID | Check | How |
|---|---|---|
| LRN-PC-1 | Real agent with and without lessons | Same failing task (e.g. a build with a missing linker) twice with a real local model through the MCP gateway: once without, once with `nexus-catdb --db A:\nexus-tests\lrn\dev.catdb mcp --allow-write`; archive steps to success and tokens |
| LRN-PC-2 | LRN-10 on real error logs | First run 2026-12-12_131431Z (fail: hints precision 0.064; 73/300 errors in mixed shapes, largest 38 errors / 13 problems). **Re-run** with a build at or after the 2026-12-12 shape change, same 300 errors and labels: report (a) errors in mixed shapes and the largest mixed shape, (b) `lessons similar` precision/recall. Pass: mixed shapes clearly fewer than 73 (target under 15); hints stay off unless precision ≥ 0.8 |
| LRN-PC-3 | Feedback on real questions | Teach a few real categories, route 50 of the person's own questions, vote with `nexus-catdb feedback`, re-route a held-out 50; archive accuracy before/after |
| LRN-PC-4 | Proxy loop blocker learns | Start `nexus-proxy` with `NEXUS_PROXY_LESSONS_DB=A:\nexus-tests\lrn\proxy.catdb`, make a tool fail twice (blocked call shows the known fix), then succeed; `nexus-catdb lessons list` shows it verified with 0 samples |
| LRN-PC-5 | Two-node lesson bundle | Export on the PC, import on a second machine with `--trust`; check `untrusted_publisher` without it, and that the peer fix arrives `learned` at 0.2 |
| LRN-PC-6 | LRN-7 model summaries (required) | Start `nexus-runtime` with a local instruct model; import this repo's HistoryTest into `A:\nexus-tests\lrn\h.catdb` (`lessons import-history`), run `nexus-catdb --db ... lessons summarize --endpoint http://127.0.0.1:<port> --model <name> --limit 50`; archive the report (summarized / rejected / failed) and a side-by-side of 50 extractive vs model summaries with a person's readability verdict |

## Embodied intelligence databases (EMB, added 2026-12-09)

Thread "Design embodied-AI database architectures"; feature page `features/embodied-databases.md`, plan
`roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md`. CPU only, no GPU work. Work folder `A:\nexus-tests\embodb`.

| Id | Check | How |
|---|---|---|
| EMB-PC-0 | Windows build and tests | `cargo test -p nexus-embodb` on Windows (symlink tests are Unix-only; the atomic rename over an existing file and 0600 creation differ on NTFS); archive the run; **DONE 2026-12-09:** 52/52 on Windows (HistoryTest runs `..._embodb_8dbb9e1`, `_7ce0c49`, `_3ccb02b`, `_d25dbf1`). |
| EMB-PC-1 | Real app atlas | Record Notepad and Windows Settings through UI Automation for 10 minutes (`atlas_observe` / `atlas_record` from the computer-use executor), then plan and replay 5 routes; count looks saved vs a screenshot-every-step agent |
| EMB-PC-2 | Atlas privacy | Search the atlas file from EMB-PC-1 for any window text typed or shown during the run (must find none) |
| EMB-PC-3 | Agent edits a real repository | `nexus-embodb mcp --code-root A:\nexus-tests\embodb\repo --tasks ... --allow-write` used by the NEXUS CLI agent and by Claude Code: `code_find` → `code_read` → `code_replace` → `cargo test` → `code_undo`; check CRLF files and Windows path separators; **DONE 2026-12-09:** 23/23 MCP checks after the CRLF and backslash fixes (runs `..._embodb_cc7a909` partial, `_d25dbf1` pass). |
| EMB-PC-4 | Sing a short `.nxvox` score | native TTS on CPU conditioned on the F0 contour; archive the audio and compare its YIN pitch track with the score |
| EMB-PC-5 | Real skill replay | compile a skill from EMB-PC-1 routes (Notepad Save As), replay 10 times, force one divergence (move a window), check the replan |
| EMB-PC-6 | Real sound memory | label the Windows notification chime and a build beep through the microphone; check recognition and that unrelated speech does not match |
| EMB-PC-7 | Owner's voice (only if the owner wants) | sign a consent with a key on the PC, record a 30 s scale, check the measured range; then revoke |
| EMB-PC-8 | Runtime routes + desktop card on Windows | in Tools > Toolkits > Embodied memory, switch it on (confirmation appears), then allow writes; run the agent flow from `crates/nexus-runtime/tests/embodb_http.rs` against the real runtime; files land in `<models>/.nexus-embodb` with owner-only ACLs |
| EMB-PC-9 | Pack and swarm share between the PC and a second node | `nexus-embodb pack-export --app notepad` from the EMB-PC-1 atlas, `pack-import --trust <key>` on a second machine, replay the skill there; then turn on swarm `share_skills` + `embodb.json` `share_apps` on the PC and `swarm_import` + `trusted_pack_keys` on the other node; the pack arrives, imports, and is never re-shared |
| EMB-PC-10 | Vocal gesture listening check (EMB-28) | see plan row EMB-PC-10; needs the owner's speakers and ears |
| EMB-PC-11 | Vault (EMB-17) and file journal (EMB-18b) on Windows | `cargo test -p nexus-embodb --test vault --test saga_fs` on A: (vault key owner-only ACL, NTFS rename over an existing file, folder moves, `journal-bench --scratch A:\nexus-tests\embodb-journal --actions 300` must report 300 restored and tree identical); archive the run **DONE 2026-12-12: run 2026-12-12_123702Z_embodb_04fb5da on the PC, debug + release pass, 300/300 tree identical, db/key files owner-only (first run 121808Z found the stack overflow, test file lock and inherited db ACL, fixed in 051bd481)** |

## Fourth mode GPU column (col 16) checks, added 2026-12-12

GPU work: needs the owner's yes (standing yes for PC GPU test runs 2026-12-06 still applies with the bounded precautions),
`docs/security/gpu-safety-rules.md`, A: drive, stop on any display event. Set `NEXUS_GPU_CELLS=1`; pick the adapter with
`NEXUS_GPU_ADAPTER` (keep the display GPU out of it if the owner prefers). Tests are `#[ignore]`d, so use `-- --ignored`.
Feature page: [features/fourth-mode-gpu-column.md](../features/fourth-mode-gpu-column.md).

- [x] FM-PC-GPU-0 (PASS 2026-12-20 on b75f42df: RX 7900 XT and RX 580 DiscreteGpu on Vulkan and DX12; listing only, no device, run first): `cargo test -p nexus-ternary-kernels --lib
      gpu_safety::tests::gpu_list_adapters -- --ignored --nocapture`. Expect the RX 7900 XT (and any other GPU) listed under
      Vulkan and/or DX12 as `DiscreteGpu`; keep the whole output (backend lines + `wgpu-log` lines) in the run. Added
      2026-12-20 after FM-PC-GPU-1/2 found "no hardware GPU adapter" on main 5413904e while `vulkaninfo` listed both GPUs.
- [x] FM-PC-GPU-1 (PASS 2026-12-20 on b75f42df, 35/35, run `2026-12-20_082129Z_fourth-mode-gpu_b75f42d`; the failure on 5413904e was partly `NEXUS_GPU_ADAPTER=7900` read as index 7900, fixed the same day): `cargo test -p nexus-runtime --test fourth_mode_gpu_cells -- --ignored --test-threads=1` (35 tests, 280 ids:
      Domains III, IV, V, IX, X, XI, XIII). Expect 35 ok, each a few ms. Archive (machine pc), then run
      `scripts/fourth_mode_cap_evidence.py --run <run>`. Record the adapter name printed in the failure/evidence detail.
- [x] FM-PC-GPU-2 (PASS 2026-12-20, 5/5 + 5/5, same run): `cargo test -p nexus-proxy --test fourth_mode_vii_deep_grid --test fourth_mode_mcp_nx_deep_grid -- --ignored
      --test-threads=1 gpu_coexec` (10 tests, 80 ids: Domains VII and VIII).
- [x] FM-PC-GPU-3 (PASS 2026-12-20, no display-driver events): negative check: unset `NEXUS_GPU_CELLS` and run one cell with `--ignored`; it must fail with "needs the
      owner's yes" and touch no GPU. Then set it, run once on each adapter (`NEXUS_GPU_ADAPTER=0`, `=1`, ...) and note which
      pass; no display flicker or driver reset event (Event Viewer, Display) at any point.
- Domain XII col-16 cells and the DMA-BUF rows (CAP-1638..1702) use the same module; their checks are FM-PC-XII-*.

## Not part of this pass

ALR-1..12 (alternative runtimes, deferred 2026-12-02) and GPU MDC-5..19 stay parked until the owner reopens them.
