# Adapter generations store (`.nexus-generations/`)

Written and read by `crates/nexus-runtime/src/adapter_generations.rs` (roadmap NT-05,
[feature](../features/adapter-generations.md)). Added 2026-12-01 at the owner's request for persistent passive and
network training generations.

## Location and layout

```text
<models_dir>/.nexus-generations/
  <first 32 hex of SHA-256(model name)>/
    index.json
    gen-<first 16 hex of the update id>.nxu   (one per generation)
```

Read by `serve` when it loads a model (any format since 2026-12-22, CSH-60), by `GET/POST
/v1/nexus/adapters/generations`, by `nexus-runtime generations`, and by the community items routes
(`/v1/nexus/swarm/share/installed`, `use`, `stop` and `remove`), which add and remove the generations marked `hub`. Nothing
else reads it. Product code never writes the model file.

## `index.json`

JSON, written whole through a temporary file and a rename. At most 1 MiB. Unknown keys are refused.

| Key | Type | Allowed | Description |
|---|---|---|---|
| `v` | int | `1` | Format version |
| `model` | string | a valid server model name | Must hash to the folder it is in |
| `base_sha256` | string | 64 lowercase hex | Hash of the model every generation was verified against: the SHA-256 of its file, or one digest over all files of a model that has several |
| `active` | string or null | an `update_id` in the list | The enabled generation |
| `generations` | array | at most 64 | See below |

Each generation:

| Key | Type | Description |
|---|---|---|
| `update_id` | 64 hex | SHA-256 of the whole `.nxu` file; checked again on every load |
| `file` | string | Must equal `gen-<first 16 hex of update_id>.nxu` |
| `parent` | 64 hex or null | Signed parent id from the manifest |
| `signer` | 16 hex | Key id of the signer |
| `rank`, `targets` | int | From the manifest |
| `dp_epsilon_milli` | int or null | Signed DP claim (NT-06) |
| `issued_at`, `expires_at`, `added_at` | int | Unix seconds; loads re-verify at `added_at` |
| `bytes` | int | File size (counts toward the growth storage cap) |
| `source` | `file`, `job`, `passive`, `network` | Shown only; never used for trust |
| `hub` | object, absent for every generation that is not from the community | See below (added 2026-12-22, CSH-48) |

`hub`:

| Key | Type | Description |
|---|---|---|
| `manifest` | 59 characters, `bafkrei...` | Address of the community item. Compared and shown, never used as a path |
| `max_rel_norm_milli` | int, 1 to 500 | The strength limit it was checked with, in thousandths of a layer's own size; used again at every load. A larger number makes the whole index refused (CWE-15) |
| `strongest_milli` | int, at most `max_rel_norm_milli` | The strongest change to one layer that the check measured. Shown |
| `previous` | 64 hex, or absent | The generation that was enabled before; enabled again when the person stops using the item |

Security: the limit for every generation without `hub` is 50 thousandths (5 percent). Builds before 2026-12-22 do not
know `hub` and refuse the index of that model, so they serve the plain model.

Example (placeholders):

```json
{
  "v": 1,
  "model": "tiny",
  "base_sha256": "<64 hex>",
  "active": "<64 hex>",
  "generations": [
    { "update_id": "<64 hex>", "file": "gen-<16 hex>.nxu", "parent": null, "signer": "<16 hex>",
      "rank": 8, "targets": 112, "dp_epsilon_milli": null, "issued_at": 1764547200,
      "expires_at": 1767139200, "added_at": 1764550000, "bytes": 1048576, "source": "job" }
  ]
}
```

## Changing it safely

Use the command or the routes; do not edit the files. A hand edit that breaks any rule makes the whole index refused
(the model then serves without generations) until it is fixed or the folder is deleted. Deleting a model's folder
removes all its generations and is safe for the model itself.

## Risks of misconfiguration

- Copying a store folder to another machine with a different model file: every load is refused with `base_changed`
  (by design).
- Giving other users write access to the models folder lets them replace both models and generations; keep it owned
  by the user who runs `serve`.
