# Runtime Flags & Settings Parity Inventory (`CCR-2`)

Updated: 2026-12-25. Tracks `nexus-runtime` environment variables and `serve` flags against the Desktop Settings UI (`claude-ui/` + `claude-rust/`), per `CROSS-CUTTING-REQUIREMENTS.md` (`CCR-2`: deny by default, no undocumented CLI-only switches).

Precedence rule: CLI flag > environment variable > Desktop Settings file > safe default (off).

## 1. Wired in Desktop Settings / UI

| Runtime env var / flag | Default | Desktop location | Notes |
|---|---|---|---|
| `NEXUS_P2P_CONTROL` | off | Settings / Swarm | Supervised runtime toggle (`CCR-2`, `NTI-106`) |
| `NEXUS_RESIDENCY_BUDGET_MB` | auto | Settings / Hardware | Memory cap for resident weights |
| `NEXUS_MATVEC_THREADS` | `min(CPUs, 8)` | Settings / Hardware | Thread pool budget (`MDC-2`) |
| `NEXUS_SPECULATIVE` | off | Settings / Runtime | Speculative decoding mode |
| `NEXUS_CHILD_SAFETY_BROAD_SCREEN` | on | Safeguards | Switchable broad screen (`NTI-154`; locked core immutable) |
| `NEXUS_SUPERVISOR_DIR` | off | Desktop supervisor | Set by desktop shell when supervising `nexus-runtime` |
| `NEXUS_MANAGEMENT_TOKEN` | generated | Desktop shell | Ephemeral CSPRNG token passed over stdin/env |
| `NEXUS_MCP_GATEWAY_URL`, `NEXUS_MCP_GATEWAY_TOKEN` | off | Settings / MCP | Connected MCP gateway coordinates |
| `NEXUS_SWARM_SETTINGS` | `<config>/swarm.json` | Swarm (`PeerSwarm.tsx`) | Includes `grants_accept`, `grants_own_peering`, `grants_require_pq` (PR `#577`) |
| `NEXUS_LIBRARY_DIR`, `NEXUS_DIRECT_*` | off / default | Settings / Direct Load | Allow-listed local folders & HF/llamafile discovery |

## 2. Security-Locked / Operator-Only (Rationale for Env/CLI Only)

| Env var / flag | Default | Rationale |
|---|---|---|
| `NEXUS_SWEEP_TRUSTED_KEYS` | empty | Pinned Ed25519 trust anchors must be provisioned out-of-band (never mutable from webview) |
| `NEXUS_MIRAGE_ALLOW_DOWNLOAD`, `NEXUS_MIRAGE_OFFICIAL` | off | Network model downloads require explicit operator action |
| `NEXUS_C2PA` | on | Content authenticity marking |
| `NEXUS_EPHEMERAL_ZERO_RETENTION` | off | Compliance mode set at process launch |
| `NEXUS_VERIFY_WEIGHTS` | on | Weight digest verification (fail closed) |
| `NEXUS_XIV_AUDIT_DB`, `NEXUS_XIV_AUDIT_KEY`, `NEXUS_XIV_CLIENT_KEYS` | off | External audit store / secret key material |
| `--profile p2p-ai`, `--p2p-token-file` | off | Separate P2P-AI node listener profile (`p2p-ai` token comes from file only) |

## 3. Performance / Tuning Knobs (Follow-Up Settings Candidates)

These remain safe off/default values today and are documented candidates for an **Advanced Tuning** section in Settings:

- Batching & scheduling: `NEXUS_BATCH_ADMIT`, `NEXUS_BATCHED_FORWARD`, `NEXUS_BATCHED_VERIFY`, `NEXUS_BATCHING`, `NEXUS_SCHED_PACE`, `NEXUS_PREFIX_DISK_ADMIT`, `NEXUS_PREFIX_DISK_CHAIN`, `NEXUS_PREFIX_FLIGHTS`, `NEXUS_PREFIX_MEDIA`, `NEXUS_IDLE_SUSPEND_SECS`, `NEXUS_MODEL_IDLE_SECS`, `NEXUS_MODEL_FREE_FLOOR_MB`
- Attention & kernels: `NEXUS_ATTN_PARALLEL_MIN_WORK`, `NEXUS_ATTN_SHARED_TILES`, `NEXUS_GROUP_PROJECTIONS`, `NEXUS_KQUANT_MULTI`, `NEXUS_KV_DTYPE`, `NEXUS_KV_SWA_RECLAIM`, `NEXUS_LOWBIT_PORTABLE`, `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`, `NEXUS_MATVEC_SHARDS_PER_THREAD`, `NEXUS_MLA_POOL`, `NEXUS_PARALLEL_ATTENTION`, `NEXUS_POOL_AFFINITY`, `NEXUS_POOL_SPIN_US`, `NEXUS_POOL_YIELD`, `NEXUS_POOL_YIELD_US`, `NEXUS_PREFILL_ATTN_ITEMS`, `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK`, `NEXUS_PREFILL_SUBCHUNK`, `NEXUS_ROPE_LONG`
- Direct-load & MoE: `NEXUS_DIRECT_HF_CACHE`, `NEXUS_DIRECT_IDENTITY`, `NEXUS_DIRECT_LIBRARY`, `NEXUS_DIRECT_LLAMAFILE`, `NEXUS_DIRECT_LOAD`, `NEXUS_DIRECT_MAX_RAM_MB`, `NEXUS_DIRECT_TRANSCODE`, `NEXUS_EXPERT_PREFETCH`, `NEXUS_EXPERT_TIER`, `NEXUS_HOT_EXPERT_CACHE`, `NEXUS_HOT_EXPERT_CACHE_MIN_HITS`, `NEXUS_ORDERED_READER`, `NEXUS_ORDERED_READER_MAX_MIBS`, `NEXUS_PIN_MAX_BYTES`, `NEXUS_RESIDENCY_PIN`, `NEXUS_ROUTE_TAIL_RESIDENCY`, `NEXUS_ROUTE_TAIL_SKIP`
- Speculative & swarm tuning: `NEXUS_MTP_VOCAB`, `NEXUS_SPEC_ADAPTIVE`, `NEXUS_SPEC_AUTO_OFF`, `NEXUS_SPEC_POLICY`, `NEXUS_SPEC_RECURRENT`, `NEXUS_SWARM_RING`, `NEXUS_SWARM_RING_TILE`, `NEXUS_ECO`, `NEXUS_FIT_ROUTE`, `NEXUS_GPU_ADAPTER`, `NEXUS_GPU_CELLS`, `NEXUS_NNS_*`, `NEXUS_NETWORK_TRAINING_TICK_SECONDS`, `NEXUS_EMBODB_SHARE_LOOP`, `NEXUS_LESSONS_SHARE_LOOP`, `NEXUS_ASR_SKIP_SILENT`, `NEXUS_GEMMA3_PAN_AND_SCAN`, `NEXUS_IDENTITY_HEADERS`, `NEXUS_DAEMON_ROOTS`, `NEXUS_DECISION_GGUF`, `NEXUS_IPC_RING_DIR`, `NEXUS_MEDIA_PLAN_*`, `NEXUS_P2P_NODE_GO_BIN`, `NEXUS_SUPERVISOR_SWEEP`, `NEXUS_STEP_CLOCK`, `NEXUS_BANDWIDTH_PROBE`, `NEXUS_LAYER_PROFILE`

## 4. Benchmark / Test / Harness Only (Not User Settings)

`NEXUS_BENCH_PICK_KEY`, `NEXUS_BENCH_PICK_RESULTS`, `NEXUS_CS_CORPUS`, `NEXUS_CS_REPORT`, `NEXUS_MUSICGEN_DIR`, `NEXUS_MUSICGEN_OUT`, `NEXUS_PARLER_DIR`, `NEXUS_RCR11_*`, `NEXUS_RCR12_*`, `NEXUS_REAL_*`, `NEXUS_SD_*`, `NEXUS_SDXL*`, `NEXUS_XIV_*` (test/lab harness flags). Not exposed in Desktop Settings because they exist strictly for offline benchmarks and regression labs.
