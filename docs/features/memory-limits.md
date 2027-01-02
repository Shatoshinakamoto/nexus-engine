# Memory limits of containers and services

Row `BML-15` of [what NEXUS learned from a big-model TPU engine](../research/tpu-big-model-lessons.md). Added 2026-12-26. It has no
switch.

## 1. Overview

NEXUS asks how much memory the computer has before it decides several things: whether a converted copy of a model fits, whether a
model is read from the disk again and again, how large a cache may grow. A container (`podman run --memory 16g`, a limit in
Kubernetes) or a service (`MemoryMax=` in a systemd unit) often gets only a part of the memory, but `/proc/meminfo` shows all of
it there too.

So NEXUS planned for the whole computer. It made a copy that was larger than the container, and the kernel ended the process. The
only way out was to know the right switch and to set it by hand.

Now the limit counts. Measured with Qwen2.5-Coder-1.5B `Q3_K_M` (0.8 GB file) in a group with 1.5 GiB:

| | Before | Now |
|---|---|---|
| What happens | the kernel ends the process after 1.9 and 1.6 seconds, in both runs | the model answers, in both runs |
| Most memory used | 1.5 GiB, the limit | 0.86 GiB |
| Weights | a copy of 1.5 GiB is started | all 338 tensors are used from the file |
| Speed | no answer | 9.3 and 9.6 tokens per second, loaded in 0.3 and 0.2 seconds |

Without a limit nothing changes: the same copy, the same speed, the same tokens.

## 2. How it works

Linux keeps such limits in control groups. A process belongs to one group, and the limits of all groups above it count as well.
`crates/nexus-ollama/src/memory_limit.rs` reads them each time the memory is asked for, because a limit can change while a
container runs.

```mermaid
flowchart LR
  A["/proc/meminfo:<br/>memory of the computer"] --> M{"smaller<br/>of the two"}
  B["/proc/self/cgroup:<br/>which group am I in?"] --> C["limits of this group<br/>and of all groups above it"]
  C --> M
  M --> D["total and free memory<br/>for all decisions"]
```

- **Total memory** is the smallest limit, or the memory of the computer when that is smaller.
- **Free memory** is what is left where it is tightest. Pages of files count as free, because the kernel drops them when memory
  runs short. A model that runs from its file therefore does not look like a full container.
- **Both versions** of the control groups are read: version 2 (`memory.max` and `memory.high`) and version 1
  (`memory.limit_in_bytes`). `memory.high` counts because the kernel slows a process down above it.

What uses these numbers:

| Decision | Page |
|---|---|
| Does a copy of the model fit, or does it run from the file? (`BML-12`) | [native low-bit kernels](native-lowbit-kernels.md#1-overview) |
| Is the model larger than half of the memory? Then prompts are read in long passes and the next layer is read ahead (`BML-13`) | [how prompts are read](prompt-blocks.md) |
| May a private copy of weights or of an expert be made, and how large may the expert cache grow? (`DRV-5`, `DRV-9`) | [drive safeguards](drive-safeguards.md) |
| Must a long run pause because memory runs short? (`DRV-14`) | [drive safeguards](drive-safeguards.md) |
| How large may the slices of a slice swarm be? At most 70 % of the free memory | [RAM ceiling](ram-ceiling.md) |
| Is there enough memory for a training run or a media job? | [passive training](passive-training.md), [media job planner](media-job-planner.md) |

## 3. How it is secure

**Threat model.** The files come from the kernel, so their content is trusted as far as the kernel is. Whoever starts the container
chooses the name of its group, and that name becomes part of a path. A wrong number must never make NEXUS less careful.

| Threat | Control | Reference |
|---|---|---|
| A model or a cache is planned larger than the container, and the process is ended | The limit counts in every decision above | CWE-400, NIST SC-5, SC-6 |
| A group name such as `/../../etc` leads out of the control group folder | A name with `..` is never used as a path; only the top folder is read then | CWE-22 |
| A strange or endless file | At most 16 KiB of each file are read, and at most 32 groups are visited | CWE-400 |
| A number that means nothing | Whatever is not a usable number counts as "no limit"; the result is never larger than the memory of the computer, so a wrong file can only make NEXUS more careful | CWE-20 |

The module writes nothing and needs no privileges.

## 4. How to use it

There is nothing to switch on. Set the limit where the container or the service is started:

```bash
podman run --memory 16g ...                     # a container; docker takes the same option
systemd-run --user -p MemoryMax=16G nexus-runtime serve --models-dir ./models   # a service or a single command
```

In Kubernetes it is `resources.limits.memory` of the container.

To see which decision was made, look at the line that the runtime prints for each model:

```text
[nexus-runtime] loaded 'model.gguf' directly (gguf-direct): 338 of 338 tensors used in place, 0 MiB transcoded into RAM
```

**How large should the limit be?** A copy is made when it is at most the limit less one eighth less 2 GiB, so 12 GiB in a container
of 16 GiB. Smaller than that, the model runs from its file; then the file should fit into the limit, or it is read from the disk
again and again.

## 5. Dependencies

None: only Rust's standard library.

## 6. Limitations and known risks

- **Linux only.** Windows can limit a program with a job object; NEXUS does not read that limit. Set `max_transcoded_mb` in
  [direct-load.json](../configuration/direct-load-json.md) there.
- **A type without a kernel is still copied**, whatever the limit is (for example `Q5_0`). When that copy does not fit, set
  `max_transcoded_mb`: the model is then refused with a message, instead of the process being ended.
- **Not everything asks.** The size that a node of the network reports, the pool of the 9router gateway, the list of devices and the
  power budget still show the memory of the computer. They only describe the machine and do not decide how a model is loaded.
- **Other programs in the same container** use the same limit. The free memory shows what they use at the moment of the decision,
  not what they will use later.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| The process is gone and the log ends in the middle (`exit code 137`, `OOMKilled`) | The limit is too small for this model. Give the container more memory, or use a smaller file |
| A model that ran from a copy before now runs from its file | The container's limit counts now. If the copy is faster for you, raise the limit |
| The limit seems not to count | `cat /proc/self/cgroup` inside the container must name a group, and `cat /sys/fs/cgroup/memory.max` (version 1: `/sys/fs/cgroup/memory/memory.limit_in_bytes`) must show the number. If `/sys/fs/cgroup` is not mounted in the container, NEXUS cannot see the limit |

## 8. Test evidence

- Seven tests in `crates/nexus-ollama/src/memory_limit.rs`: both versions, a limit on a group further up, a group without a limit, a
  name with `..`, files that hold no number, and the real files of the computer that runs the tests.
- The measurement of section 1: [`2026-12-26_130000Z_runtime-bml_bc1aca8`](../../HistoryTest/runs/2026-12-26_130000Z_runtime-bml_bc1aca8/RUN.md).
