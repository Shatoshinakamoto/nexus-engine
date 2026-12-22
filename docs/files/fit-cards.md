# Fit cards (`nexus-fit-card-v1`)

Roadmap: `RTM-4` ([runtime methods plan](../roadmap/RUNTIME-METHODS-PLAN.md)), folding in the arena
`AR-08` portable evidence sidecar (arena-nexus-engine chapter 47, `schemas/runtime-evidence-v0`). Added 2026-12-07.

## What it is

A small signed JSON file that answers one of three questions:

| Kind | Question | Made from |
|---|---|---|
| `machine` | What can this computer do? | `HardwareProfile` + CPU topology + measured bandwidth |
| `model` | What does this model file need? | the GGUF header only (no tensor data read) |
| `measured` | How fast did this model really run on this machine, at these settings? | 1-64 `nexus-runtime bench --json` reports |

Cards are written by `nexus-fit --card ...`, checked by `nexus-fit --verify-card`, and read by Rust code through
`nexus_runtime::fit_card::parse_and_verify`. Gateways and the swarm will route on them (`RTM-19`).

- Schema: [`fit-card-v1.schema.json`](fit-card-v1.schema.json) (JSON Schema 2020-12). The Rust validator in
  `crates/nexus-runtime/src/fit_card.rs` is authoritative; it also checks `ttft_us <= total_us` and MoE `used <= total`.
- Sample cards: `tests/fixtures/fit_cards/{machine,model,measured}.json` (cloud VM, Qwen2.5 0.5B Q8_0, signed by a
  throwaway test key). A unit test verifies them on every build.

## Format

```json
{
  "format": "nexus-fit-card-v1",
  "created_at": 1796679097,
  "card": { "kind": "measured", "body": { "...": "..." } },
  "sig": { "alg": "ed25519", "key_id": "<16 hex>", "public_key": "<64 hex>", "sig": "<128 hex>" }
}
```

Rules for every field:

- Strings are identifiers: 1-64 characters from `A-Z a-z 0-9 . _ + : -`. Paths, spaces, `@` and slashes are
  impossible to store.
- Numbers are integers only (times in microseconds, bandwidth in MB/s, RAM in whole GiB). This keeps the signed
  bytes canonical.
- `null` means "not measured". A measured card has no field for a prediction; unknown fields are refused.
- Hashes are 64 lowercase hex characters (SHA-256).

### `machine` body

| Field | Type | Meaning |
|---|---|---|
| `machine_id` | hex64 | SHA-256 of `"nexus-fit-machine-v1\0"` + salt + the hardware facts. Salt = signer's public key (stable per key) or 32 random bytes (unsigned cards, unlinkable). |
| `arch`, `os`, `simd` | id | e.g. `x86_64`, `linux`, `avx2` |
| `sockets`, `physical_cores`, `logical_cpus`, `numa_nodes` | int | from `cpu_topology` |
| `performance_cores`, `efficiency_cores` | int or null | hybrid CPUs only |
| `l3_total_kib` | int or null | sum over L3 groups |
| `ram_total_gib` | int | rounded to whole GiB |
| `mem_bandwidth_mb_s`, `bandwidth_knee_threads` | int or null | measured read sweep (`--no-bandwidth` leaves null) |

### `model` body

| Field | Type | Meaning |
|---|---|---|
| `model_sha256` | hex64 | SHA-256 of the file (`hash_scope: file`) or of size + first 16 MiB (`header`, for huge files) |
| `file_bytes`, `params` | int | |
| `architecture` | id | GGUF `general.architecture` |
| `dtype_bytes` | map id -> int | stored bytes per GGML type (at most 32 entries) |
| `resident_bytes`, `active_bytes_per_token`, `kv_bytes_per_token` | int | same arithmetic as `nexus-fit` prediction (NEXUS layout by default, `--layout as-stored`) |
| `moe_experts` | `[used, total]` or null | |

### `measured` body

| Field | Type | Meaning |
|---|---|---|
| `machine_id`, `model_sha256` | hex64 | link to the other two cards |
| `runtime.engine`, `engine_version`, `git_commit` | id | engine identity |
| `runtime.settings` | map | allow-listed speed settings that were set: `NEXUS_CPU_KERNELS`, `NEXUS_EXACT_TRANSPOSED_HSUM`, `NEXUS_MATVEC_THREADS`, `NEXUS_MATVEC_POOL`, `NEXUS_MATVEC_SHARDS_PER_THREAD`, `NEXUS_KV_DTYPE`, `NEXUS_SPECULATIVE`, `NEXUS_SPEC_DRAFT`, `NEXUS_SPEC_ADAPTIVE`, `NEXUS_BATCHED_FORWARD`, `NEXUS_PARALLEL_ATTENTION`, `NEXUS_GPU_LAYERS` |
| `runtime.backend`, `quant_policy` | id | from the bench report |
| `workload.prompt_sha256`, `prompt_tokens`, `generated_tokens`, `sampler` | | the prompt is identified by the hash of its token ids, never stored as text |
| `runs[]` | `{ttft_us, total_us, generated_tokens}` | raw samples, one per bench report; summaries (median decode tok/s) are derived on read |
| `tokens_sha256` | hex64 | hash of the first run's generated token ids, so two machines can show they produced the same text |
| `rss_peak_bytes`, `quality_milli` | int or null | null until really measured |
| `width_cost_us` | int array, optional | c(W) in microseconds, index = W (index 0 is 0, at most 17 entries, each 1..600,000,000); absent = not measured (PRC-45b, `--measure-widths`) |
| `batch_width` | int, optional | parallel chats per decode step from the Fibonacci search, 1..64; absent = not measured |

What AR-08 asked for and where it went: full identities (machine, model, runtime settings, numerics via
`quant_policy` and settings, sampler, workload) are required fields; raw samples by run instead of one number;
unknown stays `null`; an estimate cannot be written (no field, unknown fields refused); environment fingerprint =
`machine_id` + `runtime`.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Card leaks who made it | identifier charset forbids paths, spaces, `@`; machine id is a salted hash; RAM rounded | RTM-SR-3, CWE-200 |
| Forged or edited card | Ed25519 over `"NEXUS-FIT-CARD-v1\0"` + canonical JSON (sorted keys, integers only); key id must match the public key | NIST SI-7, SC-13 |
| Trusting any signer | `verify` returns the key id; whether that key is trusted is the caller's allow-list | NIST AC-3 |
| Oversized or hostile input | 64 KiB cap before parsing; unknown fields refused; bounded strings, maps (32) and runs (64) | CWE-400, CWE-20 |
| Secrets in settings | only the allow-listed setting names above; values cleaned | CWE-532 |
| Impossible numbers | `ttft_us <= total_us <= 1 h`; MoE `used <= total <= 4096` | CWE-20 |

The signing key is the per-user `.nxu` key (`NEXUS_UPDATE_KEY`, else `<config>/nexus/update-signing/ed25519.pk8`).

## How to change it

New fields need a new format tag (`nexus-fit-card-v2`) because v1 refuses unknown fields; add the field to
`fit_card.rs`, the schema, this page, and re-sign the fixtures. Adding a setting name to the allow-list needs a
reason that it changes speed and cannot hold a secret; record it here with the date.

| Allow-list change | Date | Requested by |
|---|---|---|
| initial 12 settings | 2026-12-07 | RTM-4 |

## Examples

```sh
nexus-fit --card machine --sign --out machine.json
nexus-fit --card model --model qwen2.5-0.5b-instruct-q8_0.gguf --sign --out model.json
for i in 1 2 3; do nexus-runtime bench qwen2.5-0.5b-instruct-q8_0.gguf --tokens 32 --prompt "..." --json > b$i.json; done
NEXUS_CPU_KERNELS=exact nexus-fit --card measured --model qwen2.5-0.5b-instruct-q8_0.gguf \
  --bench b1.json --bench b2.json --bench b3.json --commit 8a315ea --sign --out measured.json
nexus-fit --verify-card measured.json   # valid measured card, signed by key ..., median decode 34.08 tok/s over 3 runs
```

### Model card inside a `.nxm` (RTM-4, 2026-12-12)

```sh
nexus-fit --card model --model model.gguf --sign --out card.json
nexus-ollama compile-nxm model.gguf -o model.nxm --policy q8_0 --fit-card card.json
nexus-fit --verify-card model.nxm   # valid model card embedded in .nxm, signed by key ...
```

The card is stored as SEG 0 key `fit_card`. `compile-nxm` only checks its shape (a `nexus-fit-card-v1` object of at
most 64 KiB); readers (`fit_card::nxm_model_card`) read Page 0 and SEG 0 only, then run the normal size cap, schema
and signature checks. SEG 0 is covered by the file's Merkle root and preimage SHA-256, so a whole-file verify also
detects an edited card. `GET /v1/nexus/fit` and `nexus-fit` then use the card's numbers for that `.nxm`
(`basis: nxm-card`); a `.nxm` without a card, or with a card that fails verification, falls back to the file size.

A model card gives the size as this computer loads the source file. A `.nxm` compiled with `--policy q8_0` from a `Q2_K`
GGUF holds Q8_0 weights, but the GGUF itself now runs in place, so make the card for such a `.nxm` with
`NEXUS_LOWBIT_NATIVE=0 nexus-fit --card model ...`. Otherwise it names less than half of the memory the `.nxm` needs.
The same holds for a GGUF that is too big to be copied in this computer's memory, such as a 100 billion weight `Q4_K_M`
file on a 96 GiB PC: set `NEXUS_KQUANT_NATIVE=0` as well for its `.nxm` card.

Run `nexus-fit --card measured` with the same `NEXUS_*` settings as the bench runs, or pass `--setting K=V`.

Cross-machine check (PRC-41, 2026-12-13): a machine card and a model card signed on the owner's Windows PC verify
with the cloud build, and copies with one changed field are refused there and on the PC
([run](../../HistoryTest/runs/2026-12-13_114624Z_runtime-fitcard-pc-verify_196f727/RUN.md)).

## Limitations

- Model cards can be made from GGUF, safetensors and `.nexus` files (RTM-2). For `.nxm` there is no header reader:
  make the card from the source model and embed it at compile time (above).
- `rss_peak_bytes` and `quality_milli` are always null today (no measurement wired yet).
- An unsigned embedded card is only as trustworthy as the file it sits in; sign cards that are shared, and trust
  only the key ids you know (the swarm and recommender policy).
