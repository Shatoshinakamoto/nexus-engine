# NT-12 research: how often should peers share adapters? DiLoCo-style rare sharing (measured, 2026-12-07)

Roadmap row: `NT-12` in [`roadmap/NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md).
Status: **research only. Nothing ships from this page** except the trainer helper `LoraTrainer::set_adapter_tensors`
(checked copy of adapters into a trainer, with a test), which the lab needed and resuming from a round can reuse.

## 1. Question

NEXUS peers train LoRA adapters on their own data and share them in rounds. Sharing after every step costs the most
bandwidth; sharing rarely (DiLoCo: Douillard et al. 2023, OpenDiLoCo 2024) costs little but lets peers drift apart.
DiLoCo also replaces plain averaging with an outer SGD step with Nesterov momentum on the averaged change. What does
that trade look like for our adapters when every peer holds **different** data?

## 2. How it was measured

Lab: [`crates/nexus-runtime/examples/nt12_diloco_lab.rs`](../../crates/nexus-runtime/examples/nt12_diloco_lab.rs)
(test tooling only, one file from removal).

- Model: Qwen 2.5 0.5B Instruct (`.nexus`, F16), native trainer, LoRA rank 8 on all default roles
  (4.4 M trainable values; 8.8 MB per BF16 upload before compression).
- 4 workers. 64 invented facts (16 people x 4 attributes), dealt round-robin, so each worker knows 16 facts the
  others never see.
- Each worker runs 32 AdamW steps in total (lr 1e-3, batch 2), split into rounds of H = 1, 4, 16 or 32 steps.
- After each round: `avg` sets the shared adapter to the workers' average (what NEXUS rounds do today, before the
  robust combiners), or `nesterov` takes an outer SGD step (lr 0.7, momentum 0.9) on shared minus average, as DiLoCo.
- Score: mean answer loss over **all 64 facts** with the final shared adapter (base model: 2.025).

Run: [`HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579`](../../HistoryTest/runs/2026-12-07_033510Z_nt12-diloco_1524579/RUN.md) (cloud box, 4 cores, about 53 minutes).

## 3. Results

| Steps between shares (H) | Shares | Upload per worker (BF16) | Plain average | DiLoCo Nesterov |
|---|---|---|---|---|
| 1 | 32 | 281.6 MB | **0.043** | not run (same as data-parallel) |
| 4 | 8 | 70.4 MB | **0.065** | 0.766 |
| 16 | 2 | 17.6 MB | 0.241 | **0.127** |
| 32 | 1 | 8.8 MB | 0.430 | **0.344** |

Base model loss: 2.025. Every setting used the same compute (128 worker steps).

## 4. What it shows

1. **Sharing every 4 steps keeps almost all of the quality at a quarter of the bandwidth** (0.065 vs 0.043). That is
   the best trade here.
2. **Very rare sharing loses a lot with plain averaging.** With 1 or 2 shares, each worker's adapter moves far on its
   own facts and the average dilutes every one of them (0.43 and 0.24).
3. **DiLoCo's Nesterov step helps only when there are very few shares** (0.127 vs 0.241 at 2 shares; 0.344 vs 0.430
   at 1). With one share it simply extrapolates the average change by 1.33x. **With 8 shares it overshot badly**
   (0.766): momentum 0.9 builds up over rounds that each already move a lot. DiLoCo's published settings assume
   hundreds of outer rounds and data from one distribution; ours are few rounds on different data.
4. Bandwidth is not the bottleneck at this size anyway: a 0.5B adapter is 8.8 MB (about 3 MB as `.nxz`). It matters
   for the 671B adapter (126 MB, 46 MB as `.nxz`; NT-14), where sharing every few steps is still cheap next to a
   41-minute step.

## 5. Recommendation

- Keep **plain (robust) averaging** for NEXUS rounds. Do not add DiLoCo's outer Nesterov step by default: with our
  round counts it is a gamble that can make results much worse.
- Prefer **short rounds** (a few local steps per share) when peers have different data; the passive trainer's round
  length should be counted in steps as well as minutes. A follow-up row could add a "steps per round" setting.
- If an outer optimiser is tried later, it needs a much lower momentum or a warm-up and its own measured row.

## 6. Limits of this study

- One model, one seed, one data set of short invented facts that a 0.5B model learns quickly. Loss is on the training
  facts (the goal is that the merged adapter knows every worker's facts), not held-out text.
- Factors A and B are averaged separately; NEXUS's aggregator averages the products B·A and re-factors them, which
  loses less. The relative order of the settings is what this study supports, not the exact numbers.
- No poisoning, no differential privacy, CPU only.

## 7. How it is secure (the lab)

- Adapters move between trainers only through `set_adapter_tensors`, which checks names, shapes, byte lengths and
  finiteness and writes nothing unless all pass (CWE-20, CWE-130, CWE-754).
- Counts from the command line are clamped (CWE-400). No network, no files written; invented data, no personal data.

## 8. Reproduce

```bash
cargo run --release -p nexus-runtime --example nt12_diloco_lab -- qwen2.5-0.5b.nexus 32 1,4,16,32 4
```
