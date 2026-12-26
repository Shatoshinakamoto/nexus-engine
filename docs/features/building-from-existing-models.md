# Building and Training from Existing Models (`MBT-11`)

## Overview

Canonical glossary and lane map for NEXUS model-building verbs across the Workshop UI, HTTP API, CLI, and provenance records (`MODEL-BUILDING-TERMS-PLAN.md`).

## How it works

Model building is organized into two lanes — **Build** (weight repack/composition) and **Train** (adapter/continual learning) — each mapped to a canonical loopback HTTP endpoint and Hugging Face lineage relation:

| Lane | Verb | What it does | Canonical Endpoint / CLI | Lineage `relation` (HF export) |
| --- | --- | --- | --- | --- |
| **Build** | **Convert** | Re-encode a model into `.nexus`, `.nxm` v2, or `.dbrt` | `POST /v1/nexus/jobs/convert` | `converted` (`quantized`) |
| **Build** | **Variant (Abliterate)** | Write a copy of one model that refuses less, measured before and after ([page](uncensored-variants.md)) | `POST /v1/nexus/tasks/uncensor` | none (not exported) |
| **Build** | **Merge** | Combine 2–8 models (linear, SLERP, TIES, DARE, Task, passthrough, or streamed big-model merge) | `POST /v1/nexus/jobs/merge` (`jobs/fuse`, `slice-merge` / `slice-fuse` aliases) | `merge` / `fused` (`merge`) |
| **Build** | **Grow** | Depth up-scaling, FFN widening, or MoE up-cycling (`nexus grow`) | `POST /v1/nexus/jobs/grow` | `grow` (`merge`) |
| **Build** | **Bundle .nxm** | Pack multi-modal components + tokenizer + adapters into `.nxm` v2.1 with Merkle roots | `POST /v1/nexus/composite/build` (`composite-*` CLI) | `bundled` (`merge`) |
| **Train** | **Train** | Train a LoRA or adapter from your examples (`Train LoRA` / `.nxu`) | `POST /v1/nexus/jobs/lora` (`heal_distil::run_heal_job` for post-build **Heal**) | `adapter` (`adapter`) |
| **Train** | **Distil** | Distil teacher answers into a student adapter ([`nexus-runtime distil`](../commands/distil.md)). `heal_distil::run_distil_job` (`CAP-535`) is an earlier library function that only its own tests call | `nexus-runtime distil` (`distil_job.rs`) | `distilled` (`adapter`) |
| **Train** | **Self-train** | Fourth-mode consolidation, mitosis, apoptosis, unlearn, and growth limits | `POST /v1/nexus/self-train/*` (`/v1/nexus/growth/*` aliases kept) | `self-trained` (`finetune`) |
| **Train** | **Combine updates** | Merge signed `.nxu` adapter updates into a new generation | `POST /v1/nexus/adapters/merge` | `merge` (`merge`) |
| **Train** | **Passive** | Background rehearsal and consolidation within `growth_limits` | `POST /v1/nexus/training/passive` | `self-trained` (`finetune`) |

## How it is secure

- **CWE-22 (Path Traversal) / NIST SP 800-53 SI-10 / OWASP ASVS L2:** Input and output model paths are confined to approved model roots.
- **CWE-400 (Resource Bounds):** Parameter caps, storage caps, and free-disk floors (`growth_limits`, `DRV-*`) are enforced before tensor allocation.
- **Provenance & Licences:** Every build/train artifact records SHA-256 provenance and SPDX licence compatibility (`UNX-CMP-12`).

## How to use it

Invoke the canonical HTTP endpoints on `127.0.0.1:11436`, use the NEXUS Desktop Workshop tab, or run the corresponding `nexus-runtime` CLI subcommands (`convert`, `merge`, `grow`, `composite-build`, `lora`, `self-train`).

## Dependencies

- `nexus-runtime` (`convert_repack`, `fuse_native`, `grow_native`, `train_native`, `growth_limits`)
- `nexus-ollama` (`nfl_formats`, `iq_dequant`)
- `claude-ui` Workshop endpoints

## Limitations

Full checkpoint training and large-model merges remain bounded by host RAM, VRAM, and configured drive-health wear limits.

## Troubleshooting

- **Job refused due to disk/parameter cap:** Check `growth_limits` and free disk space on the target model drive.
- **Licence conflict on merge:** Inspect the SPDX compatibility report returned by `/v1/nexus/jobs/merge` before combining copyleft and permissive weights.
