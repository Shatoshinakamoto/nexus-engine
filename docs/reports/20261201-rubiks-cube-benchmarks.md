# Rubik's Cube runtime benchmarks (RCR-14), 2026-12-01

What a user of the NEXUS server sees when several chats run at once, and whether cutting the model into layer
slices (the cube's depth ring) is faster than one batched pass. Measured in the cloud and on the owner's PC with
`benchmarks/cube_bench_report.sh` ([command page](../commands/cube-bench-report.md)).

## How it was measured

- **Served path**: `serve_bench` sends N greedy requests at once through the continuous-batching scheduler
  (one batched weight pass per tick, the way `serve` runs). Each request injects 3 tokens after 8 received tokens
  and takes the injection back (undo) 4 tokens later. Reported: tokens/s, tokens/s per GB of model file, time to
  first token (TTFT), inter-token latency (ITL), injection latency (call until the first token after it entered),
  undo latency (call until the first token after the rollback), KV page use and fragmentation (share of reserved
  page capacity holding no token, averaged over busy ticks).
- **Slice axis**: `cube_bench` at 8 sessions, 16 tokens each: `whole` is one batched pass over all layers
  (1 slice); `pipeline` cuts the model into 2 / 4 / 8 slices with one worker thread per slice. All modes give the
  same token ids (same SHA-256), so only speed differs. The fastest is printed as `auto_tune.best_slices`.

## Results

### Served path

| Machine, model | Sessions | tok/s | tok/s per GB | TTFT p50 | ITL p50 / p95 | inject p50 | undo p50 | KV frag. |
|---|---|---|---|---|---|---|---|---|
| Cloud 4 vCPU, Qwen 2.5 0.5B q8 (0.53 GB) | 1 | 15.3 | 28.9 | 393 ms | 54 / 66 ms | 161 ms | 60 ms | 14.3 % |
| | 4 | 23.1 | 43.6 | 1.5 s | 134 / 176 ms | 317 ms | 143 ms | 14.3 % |
| | 8 | 25.7 | 48.5 | 3.2 s | 233 / 339 ms | 510 ms | 304 ms | 14.3 % |
| | 12 | 25.4 | 48.0 | 4.3 s | 357 / 495 ms | 754 ms | 341 ms | 14.3 % |
| PC Ryzen 9 5900X, Llama 3.2 1B q8 (1.32 GB) | 1 | 10.5 | 8.0 | 282 ms | 168 / 178 ms | 191 ms | 173 ms | 14.3 % |
| | 4 | 26.5 | 20.1 | 1.2 s | 121 / 243 ms | 428 ms | 122 ms | 14.3 % |
| | 8 | 33.4 | 25.3 | 2.2 s | 182 / 368 ms | 691 ms | 185 ms | 14.2 % |
| | 12 | 37.0 | 28.1 | 3.2 s | 245 / 487 ms | 713 ms | 238 ms | 14.2 % |

Granite 3 MoE 1B (cloud, loaded directly from GGUF) ended most requests early at end-of-text (11 to 31 tokens),
so its served numbers are mostly prefill: 4.5 / 6.3 / 8.8 / 10.1 tok/s at 1 / 4 / 8 / 12 sessions.

### Slice axis (8 sessions)

| Machine, model | whole (1) | 2 slices | 4 slices | 8 slices | best |
|---|---|---|---|---|---|
| Cloud, Qwen 2.5 0.5B | **31.2** | 13.6 | 18.2 | 20.9 | 1 |
| Cloud, Granite 3 MoE 1B | 17.5 | 13.6 | 23.2 | **33.2** | 8 |
| PC, Llama 3.2 1B | **46.4** | 14.8 | 20.7 | 23.3 | 1 |

## What it means

1. Batching pays: going from 1 to 12 concurrent chats raises total throughput 1.7x (cloud) and 3.5x (PC). Each
   chat gets slower (ITL grows with the batch), as expected for a CPU.
2. An injection enters within one or two scheduler ticks, and an undo within about one tick, at every load.
3. The paged KV cache wastes about 14 % of reserved page capacity (partly filled last pages), stable across loads.
4. For dense models the whole batched pass stays fastest, as in the earlier RCR-2 / RCR-10 measurements. **New:**
   for the Granite 3 MoE model the 8-slice stage-parallel ring was 1.9x faster than the batched whole pass on
   4 vCPU. The served path always uses the whole pass today, so MoE serving may gain from wiring the ring into the
   scheduler (RCR-2 follow-up), or from making the batched MoE pass use threads better. That needs a check on the
   PC and on larger MoE models first.

## Follow-up the same day: parallel experts

The cause was in the batched MoE pass: experts ran one after another, and their small matrices are below the
size at which a matrix product is split across threads, so one core did all expert work. Batched MoE now runs
experts on several threads (results bit-identical). Granite 3 MoE whole pass at 8 sessions went from 15.7 to
28.7 tok/s, level with the 8-slice ring (28.6 in the same session), so there is no reason left to wire the ring
into serving for MoE. Evidence: [`2026-12-01_160040Z_runtime-cube_2d137b9`](../../HistoryTest/runs/2026-12-01_160040Z_runtime-cube_2d137b9/RUN.md); full suite [`2026-12-01_160041Z_runtime-cube_2d137b9`](../../HistoryTest/runs/2026-12-01_160041Z_runtime-cube_2d137b9/RUN.md) (1097 passed, 0 failed).

## Incident during the PC run

A model file left on the PC's A: drive by an earlier run had **one flipped bit** (offset 1,186,873,468) although
nothing had written to it. The runtime's payload SHA-256 check refused every load of it, and a fresh compile from
the same GGUF was used instead. This points to a silent storage or memory fault on that PC, not to the runtime.
Running `chkdsk` on A: and a memory test is advised, and other large files on A: should be re-hashed before use.

## Evidence

- Cloud: [`2026-12-01_153845Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153845Z_runtime-cube_a179ac3/RUN.md)
- PC: [`2026-12-01_153100Z_runtime-cube_a179ac3`](../../HistoryTest/runs/2026-12-01_153100Z_runtime-cube_a179ac3/RUN.md)
