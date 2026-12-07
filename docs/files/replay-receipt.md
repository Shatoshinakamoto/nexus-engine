# Replay receipt (`.nxr`) format

Added 2026-12-07 (roadmap NT-17 d, owner asked to build the NT-12 extras in the cloud). Code:
`crates/nexus-runtime/src/replay_receipt.rs`.

## What it is

A small signed JSON file written next to a `.nxu` update by `nexus-runtime train-lora --receipt FILE`. It records the
SHA-256 of the training data and every setting the trainer used, so anyone holding the same data can run
`nexus-runtime update replay X.nxu --model M --data D --receipt FILE` and check that training gives the same adapter
bytes ([`commands/update.md`](../commands/update.md#update-replay)). Read by `update replay` only.

It is a separate file on purpose: the `.nxu` manifest key set is exact ([`nxu-format.md`](nxu-format.md)), so a new
manifest field would make every older runtime refuse every new update.

## Format

One line of canonical JSON (sorted keys, no whitespace, integers only; the same writer as `.nxu`), at most 16 KiB.
The key set is exact; unknown or missing keys are refused.

| Key | Type | Meaning and checks |
|---|---|---|
| `kind` | string | Always `nexus_replay_receipt`. |
| `update_body_sha256` | hex string | `body_sha256` of the update it belongs to; must match. |
| `peer` | hex string | Ed25519 public key; must equal the update's `peer`. |
| `data_sha256` | hex string | SHA-256 of the training data file (64 lowercase hex). |
| `media_sha256` | hex string | SHA-256 over every picture / audio file the data names: for each media row in order, `<line>\0<name>\0<file sha256>\n` (text-only data: hash of nothing). Changed pictures are caught before training. |
| `lr` | string | Learning rate as a shortest round-trip decimal (canonical JSON has no floats); finite, (0, 1]. |
| `batch` | integer | 1 to 64. |
| `seed` | integer | Adapter initialisation seed. |
| `roles` | list of strings | 1 to 32 role names, characters `[A-Za-z0-9_.]`. |
| `steps`, `rank`, `alpha_milli` | integers | Must equal the update's manifest. |
| `export_dtype` | string | `bf16`, `f16` or `f32`; must equal the update's tensors. |
| `runtime` | string | Runtime version that trained it (information only). |
| `issued_at` | integer | Unix seconds. |
| `sig` | hex string | Ed25519 signature over `NEXUS-NXR-V1\n` + the canonical JSON without `sig`. |

## Security

- Signed by the update's own key, domain-separated from `.nxu` signatures (CWE-347, NIST SC-13); bound to one update
  by body hash, steps, rank and alpha (CWE-345). Editing any value breaks the signature.
- Size cap read before parsing, canonical form and exact keys (CWE-400, CWE-20); every setting range-checked before
  training starts.
- DP updates never get a receipt: their noise comes from the OS CSPRNG and cannot be re-created.
- `train-lora` never overwrites an existing receipt path (create-new, CWE-59).
- A receipt is a claim, not proof. Only a matching replay proves the update came from this data and these settings,
  and only on machines whose training is bit-identical (cross-machine check is in the later PC pass).

## Changing the format

Any new key needs a new `kind` or signature prefix version, because readers refuse unknown keys. Changes are approved
by the network-training thread owner and logged in `docs/SECURITY-LOG.md`.
