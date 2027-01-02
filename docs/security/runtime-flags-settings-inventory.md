# Runtime Flags & Settings Parity Inventory (`CCR-2`)

Updated: 2026-12-26. Tracks `nexus-runtime` environment variables and `serve` flags against the Desktop Settings UI (`claude-ui/` + `claude-rust/`), per `CROSS-CUTTING-REQUIREMENTS.md` (`CCR-2`: deny by default, no undocumented CLI-only switches).

Precedence rule: CLI flag > environment variable > Desktop Settings file > safe default (off). One exception: a saved
direct-load setting wins over the `NEXUS_DIRECT_*` variables.

NEXUS Desktop never passes on `NEXUS_*` variables from its own environment (`claude-rust/core/src/netenv.rs`). A runtime
that the desktop starts gets only the variables this page names as set by the desktop. For every other variable, start
`nexus-runtime` by hand.

## 1. Wired in Desktop Settings / UI

| Runtime env var / flag | Default | Desktop location | Notes |
|---|---|---|---|
| `--enable-p2p-control` (`NEXUS_P2P_CONTROL`) | off | Settings / Services / NEXUS Runtime | The switch writes the flag (`CCR-2`, `NTI-106`). The routes then answer every local program, because no management token is set (section 2) |
| `--cpu-threads` (`NEXUS_MATVEC_THREADS`) | `min(CPUs, 8)` | Settings / Services / NEXUS Runtime, field "CPU threads"; Runtime page, "Auto" panel | The field writes the flag. The Auto panel saves the count in the runtime's own settings, which count when the flag is not given. The variable itself is not set by the desktop |
| `--ephemeral-zero-retention` (`NEXUS_EPHEMERAL_ZERO_RETENTION`) | off | Settings / Services / NEXUS Runtime | The switch writes the flag; it applies at the next start. It keeps the prompt cache off in memory and on disk, whatever the other variables say |
| Saved setting `speculative_decoding` (`NEXUS_SPECULATIVE`) | off | Runtime page, "Auto" panel | Saves prompt lookup on or off. The other modes (`suffix`, `early-exit`, `mtp`) have no control; they need the variable |
| `NEXUS_CHILD_SAFETY_BROAD_SCREEN` | on | Runtime page, media rules | Switchable broad screen (`NTI-154`; locked core immutable) |
| `--bench-pick-key`, `--bench-pick-results` (`NEXUS_BENCH_PICK_KEY`, `NEXUS_BENCH_PICK_RESULTS`) | not set | Settings / Services / NEXUS Runtime, fields "Public benchmark key" and "Folder with your signed results" | The fields write the options. They are for the card "Score on this computer". The key is public. A settings export leaves both out |
| `--share-datasets` (`NEXUS_SHARE_DATASETS`) | off | Settings / Services / NEXUS Runtime, "Datasets in community sharing" | The switch writes the option. The content of every package is still checked |
| `NEXUS_MCP_GATEWAY_URL`, `NEXUS_MCP_GATEWAY_TOKEN` | off | Settings / Services / MCP gateway | The desktop gives them to the proxy when the gateway is on. It does not give them to the runtime: the runtime's control routes ask for no token, so every local program could then call MCP tools through it (CWE-441). Tools / Share therefore needs a gateway and a runtime that you start by hand |
| `NEXUS_SWARM_SETTINGS` | `<config>/swarm.json` | Swarm (`PeerSwarm.tsx`) | The page changes the file, including `grants_accept`, `grants_own_peering` and `grants_require_pq` (PR `#577`). The desktop sets the variable only for a separate data folder |
| `NEXUS_LIBRARY_DIR` | usual NEXUS folder | Settings / Models, "Model downloads folder" | The desktop sets the variable when a folder is chosen |
| Saved direct-load setting (`NEXUS_DIRECT_*`) | see [direct-load.json](../configuration/direct-load-json.md) | Runtime page, direct loading | The page saves the values through the runtime. The desktop does not set the variables |
| `NEXUS_NNS_NXN` | not set | none | The desktop always sets the fixed value `auto`, so a signed speed profile next to a model is found. The runtime checks its signature and leaves the gate off until the person turns it on |
| `NEXUS_SHARE_KEY_DIR` | usual NEXUS folder | none | The desktop sets it only for a separate data folder, so that copy has its own publisher keys |

## 2. Security-Locked / Operator-Only (Rationale for Env/CLI Only)

| Env var / flag | Default | Rationale |
|---|---|---|
| `NEXUS_SWEEP_TRUSTED_KEYS` | empty | Pinned Ed25519 trust anchors must be provisioned out-of-band (never mutable from webview) |
| `NEXUS_MIRAGE_ALLOW_DOWNLOAD`, `NEXUS_MIRAGE_OFFICIAL` | off | Network model downloads require explicit operator action |
| `NEXUS_C2PA` | on | Content authenticity marking |
| `NEXUS_MANAGEMENT_TOKEN` | not set | The desktop does not make, set or send this token. A runtime that the desktop starts has none, so its management routes accept every program on this computer; only calls with a foreign `Origin` or `Host` are refused. To require a token, start `nexus-runtime` by hand with the variable set (CWE-306). The desktop then gets 401 on these routes, because it cannot send the token |
| `NEXUS_SUPERVISOR_DIR` | not set | Folder with the helper programs the runtime may start. The desktop does not set it, so the supervisor routes are switched off in a runtime that the desktop starts |
| `NEXUS_VERIFY_WEIGHTS` | on | Checks the weights of `.nexus` and `.nxm` files against the SHA-256 recorded in the file, and `.dbrt` files per tensor; a mismatch is refused. This check does not cover GGUF, Ollama and safetensors files; direct loading has its own optional checks for them. A `.nexus` or `.nxm` file without a recorded SHA-256 loads with a warning in the log |
| `NEXUS_XIV_AUDIT_DB`, `NEXUS_XIV_AUDIT_KEY`, `NEXUS_XIV_CLIENT_KEYS` | off | External audit store / secret key material |
| `--profile p2p-ai`, `--p2p-token-file` | off | Separate P2P-AI node listener profile (`p2p-ai` token comes from file only) |

## 3. Performance / Tuning Knobs (Follow-Up Settings Candidates)

The desktop does not set these variables (`NEXUS_NNS_NXN` is the one exception, see section 1), so they keep their defaults. They are candidates for an **Advanced Tuning** section in Settings:

- Memory: `NEXUS_RESIDENCY_BUDGET_MB` limits the memory of all loaded models together. Without it the runtime uses 60 % of the installed memory as a soft limit: idle models are unloaded first, and a model that is larger on its own still loads. `0` turns the limit off, a number is a hard limit. The Auto panel shows a value for it but cannot apply it.
- Batching & scheduling: `NEXUS_BATCH_ADMIT`, `NEXUS_BATCHED_FORWARD`, `NEXUS_BATCHED_VERIFY`, `NEXUS_BATCHING`, `NEXUS_SCHED_PACE`, `NEXUS_PREFIX_DISK_ADMIT`, `NEXUS_PREFIX_DISK_CHAIN`, `NEXUS_PREFIX_FLIGHTS`, `NEXUS_PREFIX_MEDIA`, `NEXUS_IDLE_SUSPEND_SECS`, `NEXUS_MODEL_IDLE_SECS`, `NEXUS_MODEL_FREE_FLOOR_MB`
- Attention & kernels: `NEXUS_ATTN_PARALLEL_MIN_WORK`, `NEXUS_ATTN_SHARED_TILES`, `NEXUS_GROUP_PROJECTIONS`, `NEXUS_KQUANT_MULTI`, `NEXUS_KV_DTYPE`, `NEXUS_KV_SWA_RECLAIM`, `NEXUS_LOWBIT_PORTABLE`, `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`, `NEXUS_MATVEC_SHARDS_PER_THREAD`, `NEXUS_MLA_BLOCK`, `NEXUS_MLA_POOL`, `NEXUS_PANEL_KERNELS`, `NEXUS_PARALLEL_ATTENTION`, `NEXUS_POOL_AFFINITY`, `NEXUS_POOL_SPIN_US`, `NEXUS_POOL_YIELD`, `NEXUS_POOL_YIELD_US`, `NEXUS_PREFILL_ATTN_ITEMS`, `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK`, `NEXUS_PREFILL_SUBCHUNK`, `NEXUS_ROPE_LONG`
- Direct-load & MoE: `NEXUS_DIRECT_HF_CACHE`, `NEXUS_DIRECT_IDENTITY`, `NEXUS_DIRECT_LIBRARY`, `NEXUS_DIRECT_LLAMAFILE`, `NEXUS_DIRECT_LOAD`, `NEXUS_DIRECT_MAX_RAM_MB`, `NEXUS_DIRECT_TRANSCODE`, `NEXUS_EXPERT_PREFETCH`, `NEXUS_EXPERT_TIER`, `NEXUS_HOT_EXPERT_CACHE`, `NEXUS_HOT_EXPERT_CACHE_MIN_HITS`, `NEXUS_ORDERED_READER`, `NEXUS_ORDERED_READER_MAX_MIBS`, `NEXUS_PIN_MAX_BYTES`, `NEXUS_RESIDENCY_PIN`, `NEXUS_ROUTE_TAIL_RESIDENCY`, `NEXUS_ROUTE_TAIL_SKIP`
- Speculative & swarm tuning: `NEXUS_MTP_VOCAB`, `NEXUS_SPEC_ADAPTIVE`, `NEXUS_SPEC_AUTO_OFF`, `NEXUS_SPEC_POLICY`, `NEXUS_SPEC_RECURRENT`, `NEXUS_SWARM_RING`, `NEXUS_SWARM_RING_TILE`, `NEXUS_ECO`, `NEXUS_FIT_ROUTE`, `NEXUS_GPU_ADAPTER`, `NEXUS_GPU_CELLS`, `NEXUS_NNS_*`, `NEXUS_NETWORK_TRAINING_TICK_SECONDS`, `NEXUS_EMBODB_SHARE_LOOP`, `NEXUS_LESSONS_SHARE_LOOP`, `NEXUS_ASR_SKIP_SILENT`, `NEXUS_GEMMA3_PAN_AND_SCAN`, `NEXUS_IDENTITY_HEADERS`, `NEXUS_DAEMON_ROOTS`, `NEXUS_DECISION_GGUF`, `NEXUS_IPC_RING_DIR`, `NEXUS_MEDIA_PLAN_*`, `NEXUS_P2P_NODE_GO_BIN`, `NEXUS_SUPERVISOR_SWEEP`, `NEXUS_STEP_CLOCK`, `NEXUS_BANDWIDTH_PROBE`, `NEXUS_LAYER_PROFILE`

## 4. Benchmark / Test / Harness Only (Not User Settings)

`NEXUS_CS_CORPUS`, `NEXUS_CS_REPORT`, `NEXUS_MUSICGEN_DIR`, `NEXUS_MUSICGEN_OUT`, `NEXUS_PARLER_DIR`, `NEXUS_RCR11_*`, `NEXUS_RCR12_*`, `NEXUS_REAL_*`, `NEXUS_SD_*`, `NEXUS_SDXL*`, `NEXUS_XIV_*` (test/lab harness flags). Not exposed in Desktop Settings because they exist strictly for offline benchmarks and regression labs.
