# Building and Training from Existing Models (`MBT-11`)

Canonical glossary and lane map for NEXUS model-building verbs across the Workshop UI, HTTP API, CLI, and provenance records (`MODEL-BUILDING-TERMS-PLAN.md`).

## Two Lanes

| Lane | Verb | What it does | Canonical Endpoint / CLI | Lineage `relation` (HF export) |
| --- | --- | --- | --- | --- |
| **Build** | **Convert** | Re-encode a model into `.nexus`, `.nxm` v2, or `.dbrt` | `POST /v1/nexus/jobs/convert` | `converted` (`quantized`) |
| **Build** | **Merge** | Combine 2–8 models (linear, SLERP, TIES, DARE, Task, passthrough, or streamed big-model merge) | `POST /v1/nexus/jobs/merge` (`jobs/fuse`, `slice-merge` / `slice-fuse` aliases) | `merge` / `fused` (`merge`) |
| **Build** | **Grow** | Depth up-scaling, FFN widening, or MoE up-cycling (`nexus grow`) | `POST /v1/nexus/jobs/grow` | `grow` (`merge`) |
| **Build** | **Bundle .nxm** | Pack multi-modal components + tokenizer + adapters into `.nxm` v2.1 with Merkle roots | `POST /v1/nexus/composite/build` (`composite-*` CLI) | `bundled` (`merge`) |
| **Train** | **Train** | Train a LoRA or adapter from your examples (`Train LoRA` / `.nxu`) | `POST /v1/nexus/jobs/lora` (`heal_distil::run_heal_job` for post-build **Heal**) | `adapter` (`adapter`) |
| **Train** | **Distil** | Distil teacher answers into a student adapter (`CAP-535` / `heal_distil::run_distil_job`) | `heal_distil::run_distil_job` | `distilled` (`adapter`) |
| **Train** | **Self-train** | Fourth-mode consolidation, mitosis, apoptosis, unlearn, and growth limits | `POST /v1/nexus/self-train/*` (`/v1/nexus/growth/*` aliases kept) | `self-trained` (`finetune`) |
| **Train** | **Combine updates** | Merge signed `.nxu` adapter updates into a new generation | `POST /v1/nexus/adapters/merge` | `merge` (`merge`) |
| **Train** | **Passive** | Background rehearsal and consolidation within `growth_limits` | `POST /v1/nexus/training/passive` | `self-trained` (`finetune`) |
