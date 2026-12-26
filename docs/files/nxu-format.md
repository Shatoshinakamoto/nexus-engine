# `.nxu` file format (v1 and v2)

Read by `crates/nexus-runtime/src/nxu.rs` (`parse_and_authenticate`, `check_against_base`), written by `build_update`.
Feature: [`features/nxu-updates.md`](../features/nxu-updates.md). Added 2026-11-30 (roadmap NT-01), requested by the
owner for passive and network training. Changes to this format need a new `v` and owner review, because peers will
depend on the exact bytes.

**v2 (2026-12-12, plan row `NTI-91`)** adds a post-quantum signature: hybrid **Ed25519 + ML-DSA-65** (FIPS 204), both
over the same bytes, both required. Everything else (layout, tensors, body hash, checks) is unchanged. v1 files still
verify; a node can refuse them with `require_pq`. Owner standing rule (auto-decide with the recommended option) covers
this bump; the design is in [`research/nti24-post-quantum-inventory.md`](../research/nti24-post-quantum-inventory.md).

## Layout

```text
[8 bytes] header length N (u64, little-endian, multiple of 8, at most 524288 = 512 KiB; 65536 before 2026-12-06)
[N bytes] header: canonical JSON, then spaces up to N
[...]     tensor data, contiguous, in the header's sorted-name order, nothing after it
```

The header is a safetensors header, so any safetensors reader can open the file. Its keys are the tensor names and
`__metadata__`. Each tensor is `{"data_offsets":[start,end],"dtype":"F32|F16|BF16","shape":[rows,cols]}`.
`__metadata__` is exactly `{"nxu":"<canonical manifest JSON>"}`.

**Canonical JSON**: keys sorted by UTF-8 bytes, no whitespace, integers only, strings escaped as `serde_json` /
`JSON.stringify` do, at most 8 levels deep. The verifier re-encodes and requires byte equality.

## Tensors

For each target `X.weight` in the manifest: `X.lora_A.weight` with shape `[rank, in]` and `X.lora_B.weight` with shape
`[out, rank]`, where `[out, in]` is the base tensor's shape. No other tensors.

Allowed targets (last name segment before `.weight`): `q_proj`, `k_proj`, `v_proj`, `o_proj`, `gate_proj`, `up_proj`,
`down_proj`, `q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj`, `attn_q`, `attn_k`, `attn_v`, `attn_output`,
`ffn_gate`, `ffn_up`, `ffn_down`, `attn_q_a`, `attn_q_b`, `attn_kv_a_mqa`, `attn_kv_b`, `fc1`, `fc2`. Names
containing `embed`, `norm`, `lm_head`, `token`, `router`, `lora_` or ending in `output.weight` (other than
`attn_output.weight`) are refused. Names use `[A-Za-z0-9._-]`, at most 200 characters.

| Entry | Why | Requested by | Date |
|---|---|---|---|
| HF projections (`q/k/v/o_proj`, `gate/up/down_proj`) | Standard LoRA targets for safetensors LLMs | design NTD-01 | 2026-11-30 |
| GGUF projections (`attn_q/k/v/output`, `ffn_gate/up/down`) | Same weights in GGUF naming | design NTD-01 | 2026-11-30 |
| DeepSeek MLA (`q_a_proj`, `q_b_proj`, `kv_a_proj_with_mqa`, `kv_b_proj`; GGUF `attn_q_a`, `attn_q_b`, `attn_kv_a_mqa`, `attn_kv_b`) | Attention projections of DeepSeek-V2/V3/R1 (671B) for 600B-class adapters; their `*_layernorm` and the MoE `gate` (router) stay refused; stacked 3-D GGUF experts (`ffn_*_exps`) are not targets yet | owner, 600B network training (roadmap NT-14) | 2026-11-30 |
| `fc1`, `fc2` | The small native MLPs `train_native.rs` fine-tunes | design section 4.3 | 2026-11-30 |

Adding a target name widens what a peer can change: add one only with a test, a reason in this table, and owner review.

## Manifest

| Field | Type | Rule |
|---|---|---|
| `v` | int | `1` (Ed25519 only) or `2` (hybrid Ed25519 + ML-DSA-65) |
| `kind` | string | `"lora_delta"` |
| `base` | object | `{"arch": [a-z0-9._-]{1,32}, "params": 1..1e13, "sha256": 64 hex}` |
| `targets` | array of strings | 1 to 1024, strictly sorted, each allowed |
| `rank` | int | 1 to 64 |
| `alpha_milli` | int | 1 to 1,000,000 (alpha × 1000) |
| `parent` | string or null | 64 hex |
| `body_sha256` | string | 64 hex: SHA-256(`NXU-BODY-V1\n` + canonical tensor table + data) |
| `stats` | object | `{"clip_norm_milli": 0..1e9, "dp_epsilon_milli": null or 0..1e9, "rows": 0..1e12, "steps": 0..1e12}` |
| `peer` | string | Ed25519 public key, 64 hex |
| `issued_at`, `expires_at` | int | Unix seconds; `0 < issued_at < expires_at <= issued_at + 30 days` |
| `sig` | string | 128 hex: Ed25519 over the signed bytes (below) |
| `pq_alg` | string | **v2 only**: `"ml-dsa-65"` |
| `pq_peer` | string | **v2 only**: ML-DSA-65 public key, 3,904 lowercase hex (1,952 bytes) |
| `pq_sig` | string | **v2 only**: ML-DSA-65 signature (pure mode, empty context), 6,618 lowercase hex (3,309 bytes), over the signed bytes |

**Signed bytes**: v1 = `NEXUS-NXU-V1\n` + canonical manifest without `sig`. v2 = `NEXUS-NXU-V2\n` + canonical manifest
without `sig` and `pq_sig` (so it includes `peer`, `pq_alg` and `pq_peer`). In v2 the Ed25519 and the ML-DSA-65
signature cover these same bytes and **both must verify** (AND-composition): a forger needs to break both algorithms.

Why this is safe against the obvious attacks:

| Attack | Result |
|---|---|
| Strip `pq_*` and relabel the file `v: 1` | Refused `bad_signature`: the v1 prefix changes the signed bytes, so the Ed25519 signature no longer matches. |
| Keep `v: 2` but drop a `pq_*` field | Refused `manifest_invalid` (exact key set per version). |
| Replace `pq_peer` with the attacker's key and re-sign only ML-DSA | Refused `bad_signature`: the Ed25519 signature covers `pq_peer`. |
| Forge Ed25519 (future quantum computer) and add an own ML-DSA key | Passes Ed25519-only trust lists; refused `peer_not_trusted` when the node pins ML-DSA keys (`trusted_pq_keys`). |

Key id = first 16 hex characters of SHA-256 of the public key (Ed25519 `key_id`; v2 also reports `pq_key_id` the same
way for the ML-DSA-65 key). Pins in `trusted_pq_keys` (network training) and `--trusted-pq-key` (`update verify`) use the
**full** SHA-256 (64 hex) of the ML-DSA-65 public key, printed as `pq_key_sha256`.

Size: v2 adds about 10.5 KB of header (hex of a 1,952-byte key and a 3,309-byte signature); the 512 KiB header cap still
fits 1024 targets.

On the network an `.nxu` may travel compressed inside a `.nxz` wrapper: [`nxz-format.md`](nxz-format.md).

## Reason codes

`too_large`, `header_too_large`, `malformed`, `not_canonical`, `manifest_missing`, `manifest_invalid`,
`unsupported_version`, `bad_signature`, `not_yet_valid`, `expired`, `peer_banned`, `peer_not_trusted`,
`body_hash_mismatch`, `wrong_base`, `target_not_allowed`, `tensor_set_mismatch`, `shape_mismatch`, `dtype_not_allowed`,
`non_finite`, `value_too_large`, `norm_too_large`, `base_unreadable`, `dp_required` (only when the verify policy sets
`max_dp_epsilon`: the update must claim `dp_epsilon_milli` at or below it and a non-zero `clip_norm_milli`; NT-06),
`pq_required` (only when the verify policy sets `require_pq` or `trusted_pq_keys`, or the environment sets `NEXUS_REQUIRE_PQ`, and the file is v1; NTI-91).

## Example manifest (placeholders)

```json
{"alpha_milli":16000,"base":{"arch":"llama","params":1235814400,"sha256":"<64 hex>"},"body_sha256":"<64 hex>","expires_at":1767139200,"issued_at":1764547200,"kind":"lora_delta","parent":null,"peer":"<64 hex>","rank":8,"sig":"<128 hex>","stats":{"clip_norm_milli":1000,"dp_epsilon_milli":8000,"rows":2000,"steps":300},"targets":["model.layers.0.self_attn.q_proj.weight","model.layers.0.self_attn.v_proj.weight"],"v":1}
```

v2 adds `"pq_alg":"ml-dsa-65","pq_peer":"<3904 hex>","pq_sig":"<6618 hex>"` (sorted into place) and `"v":2`.

## Misconfiguration risks

- Turning on `require_pq` or `NEXUS_REQUIRE_PQ` before every peer signs v2 shuts those peers out (`pq_required`); turn it on once they have
  upgraded. Leaving it off keeps classical-only (v1) files accepted, which a quantum-capable forger could abuse.
- Signing with `--classical` (v1) gives up the post-quantum signature; use it only for peers older than NTI-91.

- Raising `max_rel_norm` lets bigger (possibly harmful) changes through.
- Adding broad target names (embeddings, output head) would let a peer change what every token means.
- Sharing the signing key lets others sign as you; peers will judge your reputation by it.
