# How prompts are read

`BML-13`, 2026-12-26. Code: `crates/nexus-runtime/src/prompt_blocks.rs` (the rule), `engine.rs` (the passes),
`ordered_reader.rs` (reading ahead).

## 1. Overview

Before NEXUS writes the first word it reads the whole prompt. It can do that one token at a time or many tokens in one
pass over the weights of the model. The answer is the same to the last bit, but the waiting time is not:

- When all weights are in memory, a pass with many tokens uses the caches of the processor better.
- When the model is larger than the memory, its weights come from the disk again for **every** pass. The number of passes
  then decides how long a prompt takes.

Until 2026-12-26 every model larger than half the memory read its prompts one token at a time. Now the length of the
prompt decides. Measured on the cloud machine (4 processor threads, disk about 0.9 GB per second, each run from a cold
start):

| Model and memory | Prompt | Before | Now |
|---|---:|---:|---:|
| Qwen3 0.6B Q8_0, 0.64 GB file, 0.45 GB of memory | 32 tokens | 40.3 s | 1.5 s |
| DeepSeek-V2-Lite Q4_K_M, 10.4 GB file, 6 GB of memory | 36 tokens | 28.4 s | 13.4 s |
| the same | 69 tokens | 54.6 s | 22.0 s |
| the same | 289 tokens | about 225 s (estimated from the 69 tokens) | 16.6 and 16.7 s; in a slower hour 24.7 to 25.5 s |
| DeepSeek-V2-Lite, everything in memory | 454 tokens | 42.2 and 37.4 s | 31.1 and 23.7 s |

Writing is faster too when the model is larger than the memory, because NEXUS now reads the next weights ahead on Linux:
1.55 and 1.52 instead of 1.29 and 1.23 tokens per second in the case with 6 GB (in a slower hour 1.43 and 1.39 instead of
1.23).

The speed of a rented cloud machine changes during the day. So only compare numbers that stand in the same row: they were
measured one after the other.

Evidence: [`2026-12-26_130000Z_runtime-bml_bc1aca8`](../../HistoryTest/runs/2026-12-26_130000Z_runtime-bml_bc1aca8/RUN.md). The memory was limited with a memory group of the
operating system, so the model really had to be read from the disk again.

## 2. How it works

### 2.1 The rule

```mermaid
flowchart TD
    A[Prompt] --> B{"NEXUS_BATCHED_FORWARD=0, or a model<br/>with a layer type that has no blocks?"}
    B -- yes --> T[One token at a time]
    B -- no --> C{"Weights larger than<br/>half the memory?"}
    C -- no --> D{"Mixture of experts?"}
    D -- no --> S["Passes of up to 64 tokens"]
    D -- yes --> L["Passes of up to 512 tokens"]
    C -- yes --> E{"Long enough that one pass<br/>halves the reading?"}
    E -- no --> T
    E -- yes --> L
```

The engine decides this once, when it needs it for the first time: size of the weights, size of the memory, number of
experts and the two switches never change for a loaded model.

"Half the memory" leaves room for everything else that runs on the computer. A model between half and all of the memory may
still fit. It then also reads long prompts in passes of up to 512 tokens, which costs nothing.

### 2.2 When a pass is long enough

A model without experts reads all its weights for every token, so two tokens in one pass already halve the reading.

A mixture-of-experts model chooses a few experts per token. If a token uses `k` of `n` experts and every token chooses on
its own, a pass with `p` tokens needs the share `1 - (1 - k/n)^p` of them, while the same tokens one at a time read
`p * k/n`. NEXUS takes a pass as soon as it reads at most half as much:

| Model | Experts per token | One pass from |
|---|---|---:|
| without experts | all | 2 tokens |
| Mixtral 8x7B | 2 of 8 | 7 tokens |
| DeepSeek-V2-Lite | 6 of 64 | 18 tokens |
| a model with 128 experts | 8 of 128 | 27 tokens |
| DeepSeek V3 and R1 (671B) | 8 of 256 | 52 tokens |

The estimate is careful in both directions: tokens of one text choose alike, so a pass needs fewer experts than
calculated; and part of what single tokens read is still in memory from the token before.

Shorter chains of tokens, for example the drafts that speculative decoding checks, still go one at a time unless
`NEXUS_BATCHED_VERIFY=1` is set ([low-bit page](native-lowbit-kernels.md), `BML-3`).

### 2.3 As few passes as possible

A prompt is spread evenly over as few passes as possible. 513 tokens become passes of 257 and 256, not of 512 and 1,
because the pass with a single token would read nearly as much from the disk. DeepSeek-V2-Lite with 6 GB of memory and a
prompt of 289 tokens:

| Tokens per pass | First token after | Read from the disk |
|---|---:|---:|
| 64 | 76.6 s | 36.6 GiB |
| 128 | 51.8 and 47.8 s | 23.2 and 23.7 GiB |
| all 289 | 29.2 and 22.6 s | 9.5 GiB |
| all 289, reading ahead (2.4) | 16.6 and 16.7 s | 9.6 GiB |

The same model in memory also gains, because every expert then serves more tokens at once (454 tokens: 23.7 to 31.1 s in
one pass, 37.4 to 42.2 s in passes of 64). Models without experts that fit in memory gain nothing from more than 64
tokens (`LAT-A15`, and again measured for this change with 907 tokens of Qwen3 0.6B), so they keep 64.

Callers that hand over a prompt in small steps, such as the scheduler that serves several requests in turn, give a model
from the disk at least one whole pass per step (`GenSession::prefill_chunk`).

### 2.4 Reading ahead

The ordered reader (`DRV-6`) is one background thread that brings weights from the disk into memory in the order of the
file, shortly before the layer that needs them. Since this change:

- **It starts by itself on Linux** for a model larger than half the memory. On Windows it stays a switch
  (`NEXUS_ORDERED_READER=1`): the only run there (671B, 2026-12-09, on a drive that was already slow) took longer with it,
  and the check `BML-PC-5` decides. On Windows the reader now also tells the system about each piece before it reads it
  (`PrefetchVirtualMemory`), as it did on Linux (`madvise`).
- **It fetches whole layers for long passes.** When a pass needs at least 90 % of the experts, waiting for the router
  makes no sense. The reader then gets all weights of the next layer at once.
- For single tokens and short passes it does what it did before: the weights of the next layer without its experts, then
  the experts that the router chose.
- **It rests while everything is in memory** (Linux). A model between half and all of the memory can fit completely. Then
  there is nothing to bring, but going over the pages still costs time: a reader that never rests made writing 8 % slower.
  So the reader asks the operating system after each job whether its thread had to wait or a block came from the disk
  (`getrusage` for this one thread). After 64 jobs in a row without either, it takes only every sixteenth job, as a test.
  The first job that has to fetch something wakes it up. A reader that was switched on by hand (`NEXUS_ORDERED_READER=1`)
  never rests, and neither does one on another system.

| DeepSeek-V2-Lite | Without | Reading ahead |
|---|---:|---:|
| 6 GB of memory: prompt of 289 tokens in one pass | 22.6 s | 16.6 and 16.7 s |
| the same with the final program, in a slower hour of the machine | 31.1, 31.3 and 31.0 s | 24.7, 25.5 and 25.5 s |
| 6 GB of memory: writing | 1.29 and 1.23 tokens/s | 1.55 and 1.52 tokens/s |
| the same with the final program | 1.23 tokens/s | 1.43 and 1.39 tokens/s |
| Everything in memory: writing, mean of 6 runs, a reader that never rests | 6.15 tokens/s | 5.68 tokens/s |
| Everything in memory: writing, mean of 6 runs, the reader rests | 6.09 tokens/s | 6.12 tokens/s |
| Everything fits, but the file is not in memory yet: prompt of 289 tokens | 29.9, 31.6 and 26.0 s | 21.4, 23.8 and 21.9 s |

In memory the resting reader did 498 jobs and left out 6,106. With 6 GB it did all 3,302 jobs and never rested.
`latency_lab` prints these counters ([`reader`](../commands/latency-lab.md)).

### 2.5 The fault that held blocks back

From 2026-12-06 (`LAT-5`) until 2026-12-26 the experts of a prompt block ran on **one** processor core. A product with a
single part of work went to a second thread pool, and the first caller, which happened to ask for one thread, had fixed its
size. Single tokens did not take that way. This is why `PRC-17` on the owner's PC (2026-12-22, Gemma 4 26B-A4B) needed the
same 41 s for the experts of a prompt with and without blocks, although the block ran each expert for many tokens at once.
The fix is in `matvec_pool.rs`, and `tests/bml13_pool_under_serial_guard.rs` fails if it comes back. The evidence is in
[`2026-12-26_133000Z_runtime-bml_6cb339c`](../../HistoryTest/runs/2026-12-26_133000Z_runtime-bml_6cb339c/RUN.md).

### 2.6 A client that has gone

A long pass over a model from the disk can take minutes. If the person closes the connection meanwhile, the pass stops
between two layers. That check runs for passes of more than 128 tokens, and for passes of more than 8 tokens when the model
is larger than half the memory. All other passes stop at the next one, as before (`NTI-115`).

## 3. How it is secure

Threat model: a model file can claim any size and any number of experts; a prompt can have any length; a client can go away
in the middle of a long read. None of this may exhaust the computer, crash the runtime or change a result.

| Threat | Control | Standard |
|---|---|---|
| A huge prompt in one pass uses too much memory | A pass holds at most 512 tokens of one sequence (`MAX_PROMPT_BLOCK`) or 128 of several, whatever the switches or the file say; `forward_batch` refuses more | CWE-400, CWE-770, NIST SC-5 |
| An abandoned request keeps disk and processor busy | Slow passes stop between two layers when the client has gone | CWE-400 |
| Sizes or expert counts chosen to overflow the rule | Saturating sums; no division by a number from the file before it is checked; tested with the largest values | CWE-190, CWE-369 |
| A wrong value in a switch | Allow-lists; numbers are clamped; anything else keeps the default, or leaves the reader off | CWE-20, ASVS V5.1 |
| The reader touches memory that is no longer there | Ranges come only from bounds-checked tensors of the same mapping; the engine joins the reader before it releases the mapping | CWE-125, CWE-416 |
| The reader floods the drive | One thread, at most 2 jobs waiting, old jobs are skipped, optional speed limit; it rests when there is nothing to fetch | CWE-400, NIST SC-5 |
| A faster path that quietly changes answers | Every path gives the same bits; tested for models without experts, with experts and with latent attention | CWE-345, NIST SI-7 |

Nothing here writes to the disk, opens a network connection or needs more rights.

## 4. How to use it

It works by itself. The switches are for comparisons and for special machines
([all environment variables](../configuration/environment-variables.md)):

| Switch | Effect |
|---|---|
| `NEXUS_BATCHED_FORWARD=0` | Reads every prompt one token at a time. This is the way back to the old behaviour for models larger than half the memory |
| `NEXUS_BATCHED_FORWARD=1` | Uses passes also for prompts below the lengths in 2.2 |
| `NEXUS_PREFILL_SUBCHUNK=N` | Most tokens per pass: 8 to 512, or 8 to 128 for a model without experts that fits in memory |
| `NEXUS_ORDERED_READER=1` or `0` | Reading ahead always, or never. Not set: by itself on Linux for a model larger than half the memory, with rests while everything is in memory |
| `NEXUS_ORDERED_READER_MAX_MIBS=N` | Limits the reader to N MiB per second, for example for a drive that gets hot |
| `NEXUS_BATCHED_VERIFY=1` | Checks the drafts of speculative decoding (2 to 8 tokens) in one pass when the model is larger than half the memory |

To measure it yourself ([latency-lab](../commands/latency-lab.md); replace the path by one of your models):

```bash
cargo build --release -p nexus-runtime --example latency_lab
export LAT_ONLY=decode LAT_TOKENS=250
./target/release/examples/latency_lab /path/to/model.gguf
NEXUS_BATCHED_FORWARD=0 ./target/release/examples/latency_lab /path/to/model.gguf
```

Compare `ttft_ms` (time to the first token) and `decode_short_tok_s` (tokens per second while writing). `ids_fnv1a` must be
the same in both runs.

## 5. Dependencies

No new dependency. The hints to the operating system use two crates that the runtime already had:

| Crate | Version | Used for | Known vulnerabilities |
|---|---|---|---|
| `libc` | 0.2.191 | `madvise` (Linux) | none in OSV.dev, looked up 2026-12-26 |
| `windows-sys` | 0.61.2 | `PrefetchVirtualMemory` (Windows) | none in OSV.dev, looked up 2026-12-26 |

## 6. Limitations and known risks

- **The 671B models were not measured again.** The numbers come from a 16B model with limited memory. By calculation a prompt
  of 512 tokens takes the 671B model on the owner's PC about 94 minutes one token at a time (11 s per token on
  2026-12-01), and one pass reads the 378 GB file once. The 671B files are no longer on the PC. `BML-PC-5` measures long
  passes and a cold start there with models that fit.
- **The rule looks at the memory of the computer, or at the limit of the container** or service on Linux
  ([memory limits](memory-limits.md)). Memory that other programs use does not count. A model that would fit alone, but not
  beside them, keeps passes of 64 tokens when it has no experts, and the reader does not start by itself. Set
  `NEXUS_ORDERED_READER=1` and `NEXUS_PREFILL_SUBCHUNK=128` then.
- **Prompts below the lengths in 2.2** are read as before. For the 671B models that means up to 51 tokens.
- **Several requests at once:** a model from the disk now reads at least one whole pass of one request before the next
  request gets its turn. The pass takes about as long as a much shorter one, but the others wait for it.
- **Not in blocks:** Mamba and other layers that carry a state from token to token without a batched version, models with
  tensors on the GPU, Gemma 3n, and requests that send experts to other computers.
- **Fast drives on Windows:** the reader is off there until it is measured.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| A long prompt on a large model still takes very long | Look at the size of the file and at the free memory. If the file is larger than half the memory, passes are used from the lengths in 2.2 on. Check that `NEXUS_BATCHED_FORWARD` is not `0` |
| Two identical questions take very different times | The first one brings the weights into memory. Compare only runs from the same state |
| The drive gets hot or slow | Set `NEXUS_ORDERED_READER_MAX_MIBS`, see also [drive safeguards](drive-safeguards.md) |
| Other requests wait while a large model reads a prompt | Set `NEXUS_PREFILL_SUBCHUNK` to a smaller number, for example 64. The prompt then takes longer |
| Answers differ between two settings of these switches | That must not happen. Please report the model, both settings and the prompt |

## 8. Test evidence

- `prompt_blocks.rs`: 3 tests of the rule (lengths, limits, extreme values).
- `engine.rs`, `long_pass_tests`: one pass with 300 tokens gives the bits of 300 single tokens for three kinds of models,
  with and without reading ahead; passes over 512 tokens and mixed passes over 128 are refused; a client that has gone stops
  a slow pass.
- `tests/bml3_short_chain_verify.rs`: which chains of tokens take a pass. `tests/ordered_reader.rs` and the unit tests of
  `ordered_reader.rs`: the reader, and when it rests and wakes up.
- `tests/bml13_pool_under_serial_guard.rs`: the experts of a block use all cores.

Runs: [`2026-12-26_133000Z_runtime-bml_6cb339c`](../../HistoryTest/runs/2026-12-26_133000Z_runtime-bml_6cb339c/RUN.md) (tests),
[`2026-12-26_130000Z_runtime-bml_bc1aca8`](../../HistoryTest/runs/2026-12-26_130000Z_runtime-bml_bc1aca8/RUN.md) (measurements).

Related pages: [CPU kernel modes](cpu-kernel-modes.md), [latency fast paths](latency-fast-paths.md),
[native DeepSeek](native-deepseek.md), [serving runtime](serving-runtime.md), [what we learned from the TPU
video](../research/tpu-big-model-lessons.md).
