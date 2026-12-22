# Neuro-Synaptic `.nxn` profiles (`NNS-6`)

## 1. Overview

A `.nxn` file is a small signed sidecar that records what was measured about one exact model: the calibrated
per-layer keep fractions of the activation gate ([`NNS-1c`](neuro-synaptic-gate.md)), a suggested gate level, and the
perplexities it was measured at. It is the container from the Neuro-Synaptic plan
([`roadmap/NEURO-SYNAPTIC-PLAN.md`](../roadmap/NEURO-SYNAPTIC-PLAN.md), section 5), cut down to what exists today.

- It never holds weights (decision `NNS-D1`); it names the model by the payload SHA-256 its compiler recorded.
- It only **suggests**. Loading it installs the per-layer keeps, but the gate stays off until you turn it on
  (`NNS-D3`).
- `nexus-runtime nxn profile` measures a model and writes the file; `nexus-runtime nxn inspect` verifies and prints it
  ([command page](../commands/nxn.md)). The byte layout is in [`files/nxn-format.md`](../files/nxn-format.md).

## 2. How it works

```mermaid
flowchart LR
  M[model.nexus] --> P[nxn profile: gate off, sffn 0.9..0.5, calibrated profile]
  P --> S[lowest sffn within max rise, else profile, else none]
  S --> W[thresholds section + header + table] --> K[Ed25519 signature, update key] --> F[model.nexus.nxn]
  F --> V[nxn inspect / NexusEngine::load_nxn: size, layout, digests, signature, trusted key, base digest, ranges]
  V --> G[set_gate_profile; gate stays off]
```

- `crates/nexus-runtime/src/nxn.rs`: `build` (writer), `parse_and_verify` (reader), `Refusal` codes, `Suggestion`,
  `perplexity` and `profile_model` (measurement).
- `crates/nexus-runtime/src/engine.rs`: `base_payload_sha256()` and `load_nxn(bytes, trusted_keys)`.
- `crates/nexus-runtime/src/neuro_gate.rs`: `GateProfile::validate`, shared by the JSON and `.nxn` readers.
- `crates/nexus-runtime/src/main.rs`: `nexus-runtime nxn profile | inspect`.

`profile_model` measures perplexity on an evaluation passage with the gate off, at `sffn` 0.9, 0.8, 0.75, 0.7, 0.6 and
0.5, and with a calibrated per-layer profile. The suggestion is the lowest `sffn` keep within `--max-rise-percent`
(default 3 %) of gate-off, else the profile if it passes, else none. The gate is set back to off at the end, even
after an error.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Tampered or forged profile | Ed25519 over a domain-separated message (header plus every section's SHA-256); any changed byte is refused (tested for every single byte). | CWE-345, CWE-347, NIST SI-7 |
| Profile from an unknown party | Deny by default: only key ids in the trusted set are accepted; the CLI trusts this installation's update key (if its file exists, never created by `inspect`) and ids given with `--trust`. | NIST AC-3, CWE-345 |
| Profile for another model | The header's base digest must equal the loaded model's recorded payload digest; a model without one is refused. | NIST SI-7 |
| Hostile layout (huge counts, wrapping offsets, overlaps) | 4 MiB file cap and 16-section cap before parsing; checked arithmetic; sections aligned, ordered, non-overlapping and covering the file exactly; zero padding. | CWE-400, CWE-125, CWE-190 |
| Hidden or unknown data | Reserved bytes and unknown flag bits must be zero; reserved kinds (1, 3, 4, 5) and unknown kinds are refused, never skipped. | CWE-20 |
| Bad numbers | `GateProfile::validate` (keeps 0.05..1, finite, no repeated layer, at most 4096 layers) and suggestion range checks, in both the writer and the reader. | CWE-20, NIST SI-10 |
| Code or path injection | Plain numbers only; no names, paths, templates or code anywhere in the format. | CWE-502, CWE-94 |
| Silent quality change | Loading a profile never turns the gate on; `profile_model` always ends with the gate off. | NNS-D3, NNS-SR-1 |
| Overwriting a file | The writer uses create-new plus a hard link, so an existing file is never replaced. | CWE-367 |
| Information exposure | Refusals are fixed codes; nothing echoes file content. | CWE-209 |

The signing key is the same per-user update-signing key as `.nxu` files (`NEXUS_UPDATE_KEY`), created with 0600
permissions on first use.

## 4. How to use it

```bash
# Measure and write model.nexus.nxn next to the model (about 1.5 minutes for Qwen2.5 0.5B on the cloud CPU).
nexus-runtime nxn profile --model ~/models/qwen05.nexus

# Verify it and see the suggested level.
nexus-runtime nxn inspect --model ~/models/qwen05.nexus

# Try the suggestion (the gate is your choice).
NEXUS_NNS_GATE=sffn=0.7 nexus-runtime run ~/models/qwen05.nexus --prompt "Hello"
```

Load the profile with the model every time (opt-in; the gate still stays off until you set it):

```bash
# `auto` = the sidecar `nxn profile` wrote (`<model file>.nxn`); any other value is a path to a .nxn file.
NEXUS_NNS_NXN=auto NEXUS_NNS_GATE=profile nexus-runtime run ~/models/qwen05.nexus --prompt "Hello"
# A profile signed on another machine: trust its key id explicitly (16 lowercase hex characters, comma-separated).
NEXUS_NNS_NXN=/shared/qwen05.nxn NEXUS_NNS_NXN_TRUST=0123456789abcdef nexus-runtime run ~/models/qwen05.nexus
```

At load the runtime prints `loaded .nxn profile ... (signer <id>, suggested <level>)`, or one warning with the
refusal code; a refused profile never stops the model from loading. Auto-loading applies to `.nexus` / `.nxm` files
(direct GGUF and safetensors loads record no payload digest, so there is nothing to bind to).

From Rust: `engine.load_nxn(&bytes, &trusted)` returns the `NxnProfile` (`suggestion.gate_setting()` gives the
`NEXUS_NNS_GATE` string).

## 5. Dependencies

No new third-party dependencies: `ring` (Ed25519, CSPRNG), `sha2` and `hex` were already used by this crate. CVE
check: nothing new to check (2026-12-01).

## 6. Limitations and known risks

- Only the thresholds section exists. Modality map, predictors, fast-path tables and expert statistics are reserved
  kinds and are refused until they are built (`NNS-2`, `NNS-5`, `NNS-10`).
- The default evaluation passage is short (about 90 tokens), so perplexities are noisy: on Qwen2.5 0.5B `sffn=0.8`
  measured lower than gate-off. Pass `--eval-text` with a longer, representative text for a firmer suggestion.
- Auto-loading is opt-in through `NEXUS_NNS_NXN` (added 2026-12-01); it installs the per-layer keeps only, and the
  `profile` gate mode (or the suggested level) must still be chosen. Desktop display is `NNS-13`.
- NEXUS Desktop starts its own runtime with `NEXUS_NNS_NXN=auto` (2026-12-22, PRC-27), so a profile saved next to
  the model shows on Runtime > Speed. The signature and trust rules are the same; a runtime you start yourself
  still needs the variable. Choosing `profile` for a model with no installed profile is refused
  (`POST /v1/nexus/neuro/set` answers 400 and changes nothing).
- `NEXUS_NNS_NXN_TRUST` widens trust for every model this process loads; list only keys you control or have
  verified out of band. A malformed list trusts nobody.
- The base digest is the one the compiler recorded. With `NEXUS_VERIFY_WEIGHTS=0` the weights are not checked
  against it at load, so the binding is only as strong as that check.
- No cargo-fuzz target yet; the unit tests include a 4,000-input deterministic fuzz pass.

## 7. Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `nxn-key-not-trusted` | Signed by another installation's key. | `--trust <key id>` if you trust it, or re-profile locally. |
| `nxn-base-mismatch` | The profile was measured on a different model file. | Profile this model. |
| `nxn-base-digest-not-recorded` | The model was compiled by an older compiler. | Recompile with `nexus-ollama compile`. |
| `nxn-section-digest`, `nxn-header-corrupt`, `nxn-signature-invalid` | The file was changed or damaged. | Re-profile. |
| `.nxn profile '...' not loaded: cannot open: NotFound` | `NEXUS_NNS_NXN=auto` but no sidecar next to the model. | Run `nxn profile`, or unset the variable. |
| `NEXUS_NNS_NXN_TRUST entries must be 16 lowercase hex characters` | A key id in the trust list is malformed (the whole list is ignored). | Copy the id from `nxn inspect` output. |
| `the output already exists` | `nxn profile` never overwrites. | Choose `--out` or remove the old file yourself. |

## 8. Test evidence

- Auto-loading (`NEXUS_NNS_NXN`): trusted sidecar installed with the gate off, tampered and untrusted-signer sidecars refused while the model still loads; setting, trust-list and capped-read unit tests: [`2026-12-01_062424Z_runtime-nns_57c1a4d`](../../HistoryTest/runs/2026-12-01_062424Z_runtime-nns_57c1a4d/RUN.md).

- Unit and synthetic tests, 28 passed: [`2026-12-01_022427Z_runtime_12d05b9`](../../HistoryTest/runs/2026-12-01_022427Z_runtime_12d05b9/RUN.md).
- Qwen2.5 0.5B Q8_0, real model through the CLI: [`2026-12-01_022832Z_runtime_12d05b9`](../../HistoryTest/runs/2026-12-01_022832Z_runtime_12d05b9/RUN.md). Perplexity off 16.73;
  `sffn` 0.9: 16.88, 0.8: 16.48, 0.75: 17.05, 0.7: 16.97, 0.6: 18.60, 0.5: 21.14; calibrated profile 16.72. Suggested
  `sffn=0.7` (+1.5 %). The 736-byte file verified; a one-byte tamper (`nxn-section-digest`), a different model
  (`nxn-base-mismatch`) and an untrusted key (`nxn-key-not-trusted`) were refused.
