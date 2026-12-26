# Building and training from existing models (`MBT-11`)

## Overview

This page is the word list for building a model from models you already have. For every word it gives the step in the
desktop, the HTTP route and the command that do the work today, and it says so where one of them does not exist. The
plan behind the words is [`MODEL-BUILDING-TERMS-PLAN.md`](../roadmap/MODEL-BUILDING-TERMS-PLAN.md).

There are two groups. **Build** changes or combines weights without learning. **Train** learns from examples, almost
always into a small adapter and not into the whole model.

*Corrected 2026-12-26: this page listed commands and routes that never existed (`nexus-runtime convert`, `merge`,
`composite-build`, `lora` and `self-train`; `POST /v1/nexus/jobs/lora` and `/v1/nexus/composite/build`).*

## How it works

The desktop steps are in Models › Model Workshop. The routes are management routes of the runtime server.

| Group | Word | What it does | Desktop step | HTTP route | Command |
|---|---|---|---|---|---|
| Build | **Convert** | Writes a model in another container: `.nexus`, `.nxm` v2, `.dbrt` or an NXDB model folder. The quantisation policy can change the number format. | Convert | `POST /v1/nexus/jobs/convert` | [`nexus-ollama compile`](../commands/nexus-ollama-compile.md) (`.nexus`, `.nxm`) and [`dbrt-pack`](../commands/nexus-ollama-dbrt.md) (`.dbrt`) |
| Build | **Variant (Abliterate)** | Writes a copy of one model that refuses less, measured before and after ([page](uncensored-variants.md)). | Variant (Abliterate) | `POST /v1/nexus/tasks/uncensor` | [`nexus-runtime uncensor`](../commands/uncensor.md) |
| Build | **Merge** (was Fuse) | Combines 2 to 8 models of one architecture. Built in: linear, TIES and DARE (both need a base model), and SLERP for two models. | Merge | `POST /v1/nexus/jobs/fuse`. `POST /v1/nexus/jobs/merge` is the recipe form for two models. Its other methods (task arithmetic, passthrough and more) need the tool `mergekit`, which is not bundled. | none |
| Build | **Merge of big models** | Combines two GGUF models slice by slice, linear or SLERP, with little memory. | Big models | `POST /v1/nexus/tasks/slice-fuse` (same as `/slice-merge`) | [`nexus-ollama slice-fuse`](../commands/nexus-ollama-big-model.md) |
| Build | **Grow** | Makes a model deeper, wider or a mixture of experts. The new parts are copies: size goes up, quality does not until you train. | Grow | `POST /v1/nexus/jobs/grow` | [`nexus-runtime grow`](../commands/grow.md) |
| Build | **Bundle .nxm** | Puts several model parts (text, vision, voice, tokenizer, adapters) into one `.nxm` v2.1 file with a digest tree for each part. | Bundle .nxm | `POST /v1/nexus/composites/create`; changes with `/composites/operate` | `nexus-ollama composite-create` and the other `composite-*` commands |
| Train | **Train** | Trains a LoRA adapter for a `.nexus` model from your examples and writes a signed `.nxu` update. | Train LoRA | `POST /v1/nexus/jobs/lora-train` | [`nexus-runtime train-lora`](../commands/train-lora.md) |
| Train | **Distil** | Trains a student adapter on the answers of a teacher model. | none | none | [`nexus-runtime distil`](../commands/distil.md) and [`distil-auto`](../commands/distil-auto.md) |
| Train | **Combine updates** | Combines signed `.nxu` updates for one base model into one new signed update. | Updates (.nxu) | `POST /v1/nexus/jobs/aggregate` | [`nexus-runtime update aggregate`](../commands/update.md) |
| Train | **Passive** | Trains small adapters in the background while the computer is idle. Off by default. | Passive training | `GET` and `POST /v1/nexus/training/passive` (status, and on/off for a listed model) | [`nexus-runtime passive`](../commands/passive.md) |
| Train | **Self-train** | Trains, splits, removes and unlearns the *micro-cells* of the runtime. These small cells are a separate layer: they do not change the weights or the answers of a loaded chat model. | none | `POST /v1/nexus/self-train/consolidate`, `/mitosis`, `/apoptosis`, `/unlearn` and more; the same routes exist under `/v1/nexus/growth/` ([page](fourth-mode-domain-xiv-api.md)) | none |

Two words that are easy to misread:

- **Heal** means a short LoRA training after a Merge or a Grow, to win back quality. There is no separate Heal step:
  convert the result to `.nexus` if needed, then use **Train**. `heal_distil.rs` holds an earlier library form
  (`run_heal_job`, `run_distil_job`) that only its own tests call.
- `POST /v1/nexus/adapters/merge` does not combine updates and does not compute anything. It records that a base and an
  adapter were merged into a file that already exists, after checking the digest of that file. The file must be inside
  the models folder; any other place is refused.

### What the production record says

Merge, Grow, Train and Combine jobs of the runtime server write a production record. It names every input by SHA-256
and by its relation to the result:

| Job | `relation` in the record | Shown as in a Hugging Face model card (`hf_export_relation`) |
|---|---|---|
| Merge, and folding a LoRA into its base | `merge` | `merge` |
| Grow | `grow` | `merge` |
| Quantise (native job) | `quantized` | `quantized` |
| Train LoRA, Combine updates | `adapter` | `adapter` |

Convert writes a lineage entry instead. A bundle keeps a ledger inside the `.nxm` file. A `.nxu` update from a command
or from passive training carries its own signed manifest with the hash of the base model.

## How it is secure

- **Names and paths (CWE-22, NIST SP 800-53 SI-10):** the result of a job goes into the models folder under a checked
  name. A Merge and a Grow never replace a model that is there already. An input can be a file name in the models
  folder, or the full path of a file that you choose. Input paths are therefore *not* limited to the models folder. A
  path with `..` is refused, and an input is only read.
- **Management routes (CWE-306, CWE-352):** when a management token is set, every route in the table needs it. Calls from
  other web origins are refused.
- **Size and disk (CWE-770, NIST SC-5):** the [growth limits](growth-limits.md) (largest parameter count, largest size on
  disk, free space to keep) are checked before a Grow, a Merge, a training job of the server, `distil-auto` or
  passive training writes. For merges this is so since 2026-12-26. Convert, Bundle, Self-train and the commands
  `nexus-ollama slice-fuse`, `train-lora` and `distil` do not read them.
- **Digests (CWE-345, NIST SI-7):** Merge, Grow, Train and Combine jobs hash the input files again before they start and
  refuse a file that changed. `.nxu` updates are signed, and their signatures are checked before they are combined.
- **Licences:** a job records the licence of each input that it can detect, and `NOASSERTION` when it cannot. **A Merge
  does not refuse inputs whose licences conflict.** Check the licences yourself, or with
  [`nexus-runtime licence-detect`](../commands/licence-detect.md). For a bundle,
  [`licence-pool`](../commands/licence-pool.md) shows which parts a set of accepted licences allows.

## How to use it

In the desktop, open Models › Model Workshop and choose the step from the table. On the command line, for example:

```bash
# Convert a GGUF file, train an adapter on your own examples, then look at the update
nexus-ollama compile model.gguf -o model.nexus
nexus-runtime train-lora --help
nexus-runtime update inspect my-update.nxu
```

The HTTP routes answer on the address of your runtime server (`http://127.0.0.1:11436` in the examples of this
documentation). Each command page lists every option.

## Dependencies

No package belongs to this page alone. The code is in `nexus-runtime` (`convert_repack.rs`, `fuse_native.rs`,
`grow_native.rs`, `lora_job.rs`, `distil_job.rs`, `aggregate.rs`, `passive_train.rs`, `xiv_growth.rs`,
`growth_limits.rs`) and in `nexus-ollama` (`compiler.rs`, `big_model.rs`, `composite_v21.rs`). The feature pages name
the external crates.

## Limitations

- Training a whole large model is not offered. Train, Distil and Passive make adapters. The native `train` job makes a
  small model on the CPU.
- LoRA training needs a `.nexus` model.
- Merge needs models with the same architecture and the same tensor shapes.
- A merged or grown model is not better by itself. Measure it before you rely on it.

## Troubleshooting

- **A job is refused because of size or disk space:** read [Growth limits](growth-limits.md), section 7, and the free
  space on the drive with the models folder.
- **`LoRA training needs a .nexus model`:** convert the model first.
- **A merge method is refused:** only linear, SLERP, TIES and DARE are built in.
