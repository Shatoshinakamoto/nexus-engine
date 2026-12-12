# `.nxu` model updates: signed, data-only LoRA deltas

Roadmap row **NT-01** of [`NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md); design section 5 of
[`network-training-design.md`](../architecture/network-training-design.md). Code: `crates/nexus-runtime/src/nxu.rs`.
Command: [`commands/update.md`](../commands/update.md). File format: [`files/nxu-format.md`](../files/nxu-format.md).

## 1. Overview

A `.nxu` file carries one trained change to a model: a LoRA adapter (`A`, `B` per target weight) for **one exact base
model**, signed by the installation that trained it. Passive training will write these files, and the planned network
mode will only ever move these files between peers. Because the verifier is strict and runs offline, this is the safe
foundation the later steps build on.

What exists now: the format, the signer, the fail-closed verifier, and `nexus-runtime update sign / verify / inspect`.
Not yet: the HTTP route (`POST /v1/nexus/updates/verify`), GGUF and `.nxm` bases, fuzzing (NT-02), passive training
(NT-03) and any network code.

## 2. How it works

```mermaid
flowchart LR
  A[adapter .safetensors<br/>PEFT names ok] --> S[update sign]
  B[base .safetensors] --> S
  K[(update-signing key<br/>owner-only file)] --> S
  S --> U[u.nxu]
  U --> V{update verify}
  B --> V
  V -->|ok| OK[verified: id, key id, manifest, relative norms]
  V -->|refused| R[reason code, exit 1]
```

- The file is a normal safetensors file. Its header is canonical JSON, and `__metadata__` holds exactly one key, `nxu`:
  the canonical-JSON manifest (base hash, family, parameter count, sorted target list, rank, alpha, parent, body hash,
  training claims, signer key, validity window, signature).
- The signature (Ed25519) covers `NEXUS-NXU-V1\n` + the manifest without `sig`. The manifest binds
  `body_sha256` = SHA-256 of `NXU-BODY-V1\n` + the canonical tensor table + the data bytes, so every byte is covered.
- The verifier runs in this order and stops at the first failure: size, structure, manifest, signature, validity window,
  peer policy (banned / trusted-only), body hash, base match, exact tensor set, shapes, values, relative norm.
- Relative norm: `||(alpha/r)·B·A||_F / ||W||_F` per target, computed exactly from two `r×r` Gram matrices without
  forming `B·A`. Default cap 0.05.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Code execution through a model file | Safetensors only: JSON header plus raw numbers. No pickle, no converter, no template, no tokenizer, no shell. A pickle file renamed to `.nxu` is refused as malformed. | CWE-502, CWE-94 |
| Forged or altered update | Ed25519 (`ring` 0.17.14) with domain prefixes; body hash covers names, dtypes, shapes and data; another key's signature is refused. Since 2026-12-12 (NTI-91) new files are format v2 with a second, post-quantum ML-DSA-65 signature (aws-lc-rs) that must also verify; see [post-quantum-tls.md](post-quantum-tls.md) | CWE-345, CWE-347, NIST SI-7, FIPS 204 |
| Parser confusion | Header and manifest must equal their canonical re-encoding (sorted keys, no whitespace, integers only), which also rejects duplicate keys and floats; exact field sets | CWE-20, CWE-1286, CWE-436 |
| Hidden payloads | Tensors contiguous in sorted order, no gaps, no overlap, no trailing bytes; exactly one metadata key; tensor set must equal the signed target pairs | CWE-20 |
| Poisoning a sensitive weight | Allow-list of targets: attention and MLP projections only; embeddings, norms, output head, routers, biases refused | CWE-184 |
| A huge or wild update | Non-finite values refused; element cap 1e4; relative-norm cap; rank 1 to 64; at most 1024 targets | integrity bound |
| Replay of old updates | `issued_at` / `expires_at`, at most 30 days, 5 minutes skew | CWE-294 |
| Resource exhaustion | File cap (256 MiB) checked before reading; 512 KiB header cap (fits 1024 targets with long names); checked arithmetic | CWE-400, CWE-770, CWE-190 |
| Overwriting or following links | Output written to `.part` with `create_new`, then hard-linked (fails if the output exists); input symlinks refused | CWE-59, CWE-367 |
| Key theft or misuse | Separate key from the media provenance key; 0600 file in a 0700 folder; never logged or printed | CWE-732, NIST SC-12 |
| Information leaks | Refusals are fixed reason codes; no free-text fields exist in the manifest | CWE-209, CWE-200 |

Passing the verifier means "well-formed, for this base, inside the bounds, signed by that key". It does not mean the
update is good; that is the job of the aggregator and held-out gate (NT-03, NT-04).

## 4. How to use it

```bash
# Sign an adapter trained on base.safetensors (creates the key on first use).
nexus-runtime update sign --adapter adapter.safetensors --base base.safetensors \
  --out my-update.nxu --arch llama --alpha 16 --rows 2000 --steps 300

# Verify it against the base (exit code 1 and a reason code on refusal).
nexus-runtime update verify my-update.nxu --base base.safetensors --arch llama

# Check signature and structure without a base and print the manifest.
nexus-runtime update inspect my-update.nxu
```

Library use: `nxu::build_update`, `nxu::verify(bytes, &base, &VerifyPolicy::at(now))`, or the two halves
`parse_and_authenticate` and `check_against_base`. Implement `BaseView` for other base kinds.

## 5. Dependencies

No new crate. `ring` 0.17.14 (Ed25519, via `media_signing`), `serde_json`, `sha2`, `hex`, all already pinned in the
workspace. CVE status: no new dependency, so nothing new to check; see `docs/SECURITY-LOG.md` (2026-11-30).

## 6. Limitations and known risks

- `update sign/verify` on the command line take single-file `.safetensors` bases. `.nexus` models (including those
  converted from GGUF) are verified through `lora_overlay::NexusBase` by the server routes, `run --adapter` and
  [adapter generations](adapter-generations.md) (NT-05).
- `update sign` hashes the whole base file; for very large bases pass a known hash through the library API.
- The relative-norm cap bounds the size of a change, not its direction: a small, targeted backdoor can pass. Robust
  aggregation, canaries and reversible generations (design section 7) are the next layers.
- The signing key is a file. `TODO(security)`: an OS key store or FIDO-backed key, as for code signing.

## 7. Troubleshooting

| Message / code | Meaning | Fix |
|---|---|---|
| `wrong_base` | The update was made for another base file, family or parameter count | Verify against the base it names (`update inspect` shows its hash) |
| `tensor_set_mismatch` | Tensors do not match the signed target list | The file was edited; get a fresh copy |
| `norm_too_large` | The change is larger than the cap allows | Train with a smaller learning rate or alpha, or raise `--max-rel-norm` only for your own files. Measured: DeepSeek-Coder-V2-Lite at lr 1e-3 crossed the 5 % cap after 16 steps; use lr at or below 5e-4 for DeepSeek rounds |
| `not_canonical` | The header or manifest is not in canonical form | Re-create the file with `update sign`; do not edit it with other tools |
| `expired` | Older than its validity window | Re-sign a fresh copy |
| `dp_required` | The verify policy requires differential privacy and the update has no claim, or a claim above the limit | Train with DP ([differential-privacy.md](differential-privacy.md)) |
| `an adapter targets a tensor that updates may not change` | Adapter includes embeddings, norms or the output head | Train only attention / MLP projections |
| `the output already exists` | Signing never overwrites | Choose a new `--out` |

## 8. Test evidence

- [`2026-11-30_084221Z_nxu-fuzz_7f07cfb`](../../HistoryTest/runs/2026-11-30_084221Z_nxu-fuzz_7f07cfb/RUN.md) (NT-02): `fuzz_nxu_file` and `fuzz_nxu_signed` (libFuzzer + ASan), 300 s each, no crash.

- [`2026-11-30_073625Z_nxu-updates_f4e4bd7`](../../HistoryTest/runs/2026-11-30_073625Z_nxu-updates_f4e4bd7/RUN.md): 14 unit
  tests in `nxu.rs` (one per refusal class), 3 `media_signing` tests, and `tests/nxu_cli.rs` (sign, verify, inspect,
  wrong base, flipped byte, norm cap, pickle bytes, no overwrite, key mode 0600). 18 passed.
- [`2026-11-30_073644Z_runtime_f4e4bd7`](../../HistoryTest/runs/2026-11-30_073644Z_runtime_f4e4bd7/RUN.md): full
  `nexus-runtime` lib + bin suite, 667 passed, 0 failed.

### 2026-12-06: real 671B adapter and `.nexus` bases

- A full-roles DeepSeek-V3 671B adapter (488 targets, rank 8) is 126,479,536 bytes as BF16 `.nxu` and 46,227,871 bytes as `.nxz`. Evidence: [`HistoryTest/runs/2026-12-06_205646Z_nt14-671b-train_eb52584`](../../HistoryTest/runs/2026-12-06_205646Z_nt14-671b-train_eb52584/RUN.md).
- `nexus-runtime update verify --base` accepts a `.nexus` base as well as `.safetensors`; `--arch` must then match the family the file records (else `wrong_base`). Evidence: [`HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0`](../../HistoryTest/runs/2026-12-06_215930Z_nxu-verify-nexus-base_fd60bc0/RUN.md).
