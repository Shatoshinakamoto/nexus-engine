# NT-12 research: verifiable training by replay (measured, 2026-12-07)

Roadmap row: `NT-12` in [`roadmap/NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md).
Status: research. Follow-up `NT-16`: `nexus-runtime update replay` was built the same day ([command](../commands/update.md)).

## 1. Question

Today a signed `.nxu` proves **who** made an update and **which base** it is for, and the verifier and robust
aggregator bound **how far** it can move the model. Nothing proves the update came from honest training on the data
the peer claims. Can a NEXUS peer check that?

Options from the literature, briefly: zero-knowledge proofs of training (far too slow for LLM-size training today),
trusted hardware attestation (hardware-specific, not something the swarm can require), and **replay**: re-run the
claimed training and compare. Replay is only possible when training is bit-reproducible. That was measured here.

## 2. Measurement

`nexus-runtime train-lora` was run repeatedly with the same data, seed and settings, changing what should not matter:
thread count (`RAYON_NUM_THREADS` 1, 2, 4), resident vs slice-swept mode, run to run. The adapter bytes were compared
by `body_sha256` from `update inspect` (hash of the tensors; it excludes the signature and timestamps). A seed change
was the control. Models: SmolVLM-256M (Q8_0 GGUF) and Qwen 2.5 0.5B (`.nexus`, F16); BF16 and F32 export.

Run: [`HistoryTest/runs/2026-12-07_070829Z_nt12-replay-determinism_821f9be`](../../HistoryTest/runs/2026-12-07_070829Z_nt12-replay-determinism_821f9be/RUN.md).

## 3. Results

| Model | Export | Runs compared | Same bytes? |
|---|---|---|---|
| SmolVLM 256M | BF16 | 2 x default threads, 1 thread, swept, swept 1 thread | **yes, all 5** |
| SmolVLM 256M | F32 | default, 1 thread, swept, swept 2 threads | **yes, all 4** |
| SmolVLM 256M | F32 | seed 7 (control) | differs, as expected |
| Qwen 2.5 0.5B | F32 | default, 1 thread, swept | **yes, all 3** |

Native LoRA training is **bit-reproducible on one machine**, independent of thread count and of resident vs swept
mode (the swept path recomputes the same operations in the same order). Re-running a 10-step SmolVLM job took 13 to
22 s; Qwen 0.5B 66 to 89 s.

## 4. What replay can and cannot verify

- **Can:** given the base, the exact data file, seed, settings and runtime version, anyone can re-run and check that
  the published update equals honest training, bit for bit. Spot-checks are cheaper: replay a random subset of
  updates, or (with step checkpoints) a random step.
- **Cannot:**
  - Private data. The verifier needs the data. That fits public or shared datasets, a closed group, or the owner's own
    machines, not the private passive training most peers do.
  - Differentially private training. DP noise comes from the OS CSPRNG on purpose so nobody can subtract it
    (NT-06); a replay cannot match it. A seeded noise source would make DP runs replayable but would let anyone with
    the seed remove the noise, which breaks the privacy guarantee. Not recommended.
  - Different machines are **not yet measured**: CPU instruction sets (AVX2 vs AVX-512), operating system and
    compiler versions can change float rounding. That needs the PC (Windows) vs cloud (Linux) comparison in the
    later full PC pass.

## 5. Recommendation and proposed row

Propose `NT-16` **replay receipts** (not built): an optional signed manifest block with the data file's SHA-256,
the seed, every training setting and the runtime version, plus `nexus-runtime update replay X.nxu --data D` that
re-trains and compares `body_sha256`. Use: public-dataset rounds and closed groups, where a peer's update can be
re-checked by anyone holding the data. Prerequisite: a cross-machine determinism check (PC pass).
Keep the existing controls (signature, base check, norm cap, robust aggregation, DP) as the defences for private data.

## 6. Limits

- Two small models, 10 steps, one machine; MoE and DeepSeek MLA paths and the 671B swept path were not replayed.
- Replay costs as much as the training itself.

## 7. Reproduce

```bash
nexus-runtime train-lora MODEL --data rows.jsonl --out a.nxu --steps 10 --batch 2 --rank 8 --lr 5e-4 --export-dtype f32
RAYON_NUM_THREADS=1 nexus-runtime train-lora MODEL --data rows.jsonl --out b.nxu --steps 10 --batch 2 --rank 8 --lr 5e-4 --export-dtype f32 --sweep
nexus-runtime update inspect a.nxu | grep body_sha256; nexus-runtime update inspect b.nxu | grep body_sha256
```
