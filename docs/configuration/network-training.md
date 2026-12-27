# `network-training.json`: network training policy

Read by `nexus-runtime serve` (the network training loop), `GET/POST /v1/nexus/network/training` and
`nexus-runtime network-training` ([feature](../features/network-training.md), roadmap NT-08).

## Location, format and reload

- **Location:** `NEXUS_NETWORK_TRAINING` when set, otherwise `network-training.json` next to the growth limits file in
  the per-user NEXUS configuration folder. The command takes `--policy FILE`. **Setting `NEXUS_GROWTH_LIMITS` moves
  this file too**: it is then looked for in the folder of the file you named
  ([details](growth-limits.md#files-that-move-with-it)).
- **Format:** JSON. Unknown keys are refused. A missing file means nothing is enabled. At most 256 KiB, regular file
  only.
- **Reload:** the serve loop reads it again on every tick, so changes apply within `NEXUS_NETWORK_TRAINING_TICK_SECONDS`
  (default 30).
- **Writes:** validated, then written atomically.

## Keys

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `models` | array | `[]` | at most 64 | no | Models that take part (below). Empty = off. |
| `require_dp` | bool | `true` | | no | Receive and publish only updates with a signed DP claim at or below `max_dp_epsilon_milli`. Recommended `true` (NT-06). |
| `max_dp_epsilon_milli` | int | 8000 | 100-100000 | no | Largest accepted ε × 1000. 8000 matches the design's budget; lower is stricter. |
| `max_rel_norm_milli` | int | 50 | 1-500 | no | Network norm cap (‖ΔW‖ / ‖W‖ × 1000). 50 = 5 %. Raising it lets single updates move the model further. |
| `method` | string | `trimmed-mean` | `trimmed-mean`, `median`, `multi-krum` | no | Robust combination of a round. |
| `trim_milli` | int | 200 | 0-499 | no | Share of the updates trimmed from each end per coordinate (`trimmed-mean`). The number is rounded down, but from three updates on at least one update is trimmed from each end, unless this key is 0. |
| `krum_f` | int | 1 | needs `2f + 3 ≤` updates | no | Bad updates Multi-Krum assumes. |
| `rank` | int | 8 | 1-64 | no | Rank of merged rounds. |
| `min_updates` | int | 3 | 3-256 | no | Fewest checked updates for a round. Larger values resist poisoning better. |
| `max_pending` | int | 32 | `min_updates`-256 | no | Most updates waiting per model (resource cap). |
| `round_minutes` | int | 60 | 1-10080 | no | Fewest minutes between rounds. |
| `trusted_signers` | array of strings or null | null | at most 1024, each 64 lowercase hex | no | Trusted-signers mode: only these Ed25519 public keys are accepted. |
| `max_update_mib` | int | 256 | 1-256 | no | Largest accepted blob. |
| `max_new_signers` | int | 3 | `min_updates`-256 | no | Sybil control (NT-10). Most signers this node does not know yet that one round admits. New signers also hold at most twice this many inbox places. Rounds admit only as many new signers as they need to reach `min_updates`; once that many established signers take part, new ones stay a strict minority. Lower is safer; it cannot go below `min_updates`, or a new network could never hold its first round. |
| `require_pq` | bool | false | true/false | no | NTI-91 (2026-12-12). Refuse received updates without an ML-DSA-65 post-quantum signature (format v1, refusal `pq_required`). **Secure value: true** once every peer you train with signs v2. The `update` command signs v2 since 2026-12-12; training jobs of the runtime, passive training and signing in the desktop do so since 2026-12-26, so `true` refuses the update files they made before. false keeps older peers working. `NEXUS_REQUIRE_PQ=1` has the same effect whatever this setting says (since 2026-12-26). NIST SC-13, FIPS 204. |
| `trusted_pq_keys` | array of strings, may be left out | not set | at most 1024, each 64 lowercase hex | no | Since 2026-12-26. Only updates signed with one of these ML-DSA-65 keys are accepted (refusal `peer_not_trusted`); it implies `require_pq`, which alone accepts the second signature of any key. Each value is the SHA-256 of a signer's public key, printed as `pq_key_sha256` by `nexus-runtime update inspect`. **Secure value:** list the keys of your signers when you also use `trusted_signers`; an empty list accepts nobody. Versions before 2026-12-26 refuse a file that has this key. CWE-347, NIST IA-3. |
| `established_hours` | int | 24 | 0-8760 | no | Sybil control (NT-10). Hours after a signer's first counted round before it counts as established. It must also have been counted more often than left out. Larger values slow down a patient attacker. 0 is for labs only. Trusted signers are always established. |

### `models[]`

| Key | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `model` | string | | a server model name (no separators, `..`, `:`), listed once | yes | A `.nexus` model in the models folder. |
| `enabled` | bool | | | yes | Receive, check and merge updates for it. |
| `publish` | bool | `false` | | no | Also publish merged rounds and its own enabled local generation. Off means receive-only (design `network.share_updates`). |

No key holds a secret. The update signing key is a file (`NEXUS_UPDATE_KEY` or the default key location).

## Environment variables

| Variable | Effect |
|---|---|
| `NEXUS_NETWORK_TRAINING` | Policy file path |
| `NEXUS_NETWORK_TRAINING_LOOP=0` | Turns the serve loop off (operator override) |
| `NEXUS_NETWORK_TRAINING_TICK_SECONDS` | Loop interval, 5-3600, default 30 |

## Example (placeholders)

```json
{
  "models": [
    { "model": "support-assistant", "enabled": true, "publish": false }
  ],
  "require_dp": true,
  "max_dp_epsilon_milli": 8000,
  "max_rel_norm_milli": 50,
  "method": "trimmed-mean",
  "trim_milli": 200,
  "rank": 8,
  "min_updates": 5,
  "max_pending": 32,
  "round_minutes": 120,
  "trusted_signers": null,
  "max_update_mib": 64,
  "max_new_signers": 5,
  "established_hours": 24,
  "require_pq": false
}
```

## State it creates

`<models_dir>/.nexus-network/<first 32 hex of SHA-256(model name)>/` holds `status.json` (at most 1 MiB: counters,
waiting updates, published ids, the replay list, and at most 2048 signer records of the Sybil controls) and `inbox/<16 hex>.nxu` (checked updates waiting for a round). Merged rounds go to
the adapter generations store ([files/adapter-generations-store.md](../files/adapter-generations-store.md)).
