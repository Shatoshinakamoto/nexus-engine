# Route tail skip for MoE models run from disk (BSL-13, opt-in, lossy)

Attribution: the rule follows Basalt's `--route-tail-skip` (Jesús Gulfo, MIT,
`include/basalt/kernels/route_lossy.hpp`, `src/kernels/cuda/route_tail_skip.cu`, commit 2b9ba7f). The NEXUS code
(`crates/nexus-runtime/src/route_tail.rs`) was written from that design; no code was copied. Basalt asks "does a GPU
hold this expert"; NEXUS asks "is it in RAM". Licence text: `third_party/licenses/basalt-MIT.txt`.

## 1. Overview

A routed mixture-of-experts (MoE) model that is larger than RAM runs from a memory map. Each token routes to k
experts per layer, and an expert that is not in RAM is read from disk. On 600B-class models those reads are most of
the step time. A token usually puts most of its router weight on its first few experts. The route tail skip leaves
out an expert only when both are true:

1. it ranks R or lower (0-based, of the token's k) by router weight, and
2. it is **not resident**, so reading it would touch the disk.

The weights of the experts that are kept stay as they are (no renormalisation), as in Basalt. Rank 0 is never
dropped. The output changes, so this is a switch only and is **never on by default**.

## 2. How it works

```mermaid
flowchart LR
  R[router: k experts + weights] --> T{rank >= R?}
  T -- no --> K[run expert]
  T -- yes --> M{resident?}
  M -- yes --> K
  M -- no --> D[leave out, weight not added]
```

- **Where.** In the token-by-token MoE block (`engine.rs`, after routing and the NNS-3 trim), on single-token steps
  only. Chains of two or more tokens (prompt processing, speculative verification) and the batched path are never
  changed (`InferenceState::in_chain`). Basalt also applies it to decode windows only.
- **Residency** (`NEXUS_ROUTE_TAIL_RESIDENCY`):
  - `os` (Unix default): every page of the expert's gate/up/down tensors is in the OS page cache (`mincore`).
    Tensors held in RAM buffers (not file-backed) always count as resident.
  - `tier`: the expert is a member of the BSL-9 hot tier (`NEXUS_EXPERT_TIER=1`). This is the default on Windows,
    where the page cache of a mapped file cannot be read cheaply. With the tier off, nothing counts as missing, so
    nothing is dropped.
  - `none`: every expert counts as missing. This is a worst-case study mode. It shows how much quality the rule
    can cost, on any machine, without a memory limit.
- **Counters.** `entries`, `checked` (tail entries whose residency was looked at), `missing` and `dropped`, in
  `/api/ps` (`nexus_serving.route_tail`) and on stderr after `nexus-runtime run`.

## 3. How it is secure

Threat model: no new trust boundary. The inputs are operator environment variables and the engine's own routing.

| Control | Threat | Reference |
|---|---|---|
| Off unless set; never applied to prompts, verification or batched steps | silent answer changes | NIST CM-6, CISA Secure by Design |
| Env values allow-listed and range-checked (R 1..15); a bad value turns the feature off with one fixed log line that does not echo the value | bad config, log injection | CWE-20, CWE-117, NIST SI-10 |
| `mincore` only over a read-only file-backed tensor slice the engine owns, aligned down to its page, one result byte per page; an error counts as resident (no drop) | out-of-bounds reads; unknown answers changing output | CWE-125, NIST SI-17 |
| Rank 0 is never dropped; residency is checked only for tail entries (at most k - R per token) | empty expert sets, extra syscalls | CWE-400 |
| Counters only, no token ids or paths | information exposure | CWE-200 |

## 4. How to use it

```bash
# Drop only the last of each token's k experts, when it is not in the page cache:
NEXUS_ROUTE_TAIL_SKIP=on nexus-runtime serve --models-dir ...
# Drop ranks 4.. (of k), Windows with the hot tier as the residency source:
NEXUS_EXPERT_TIER=1 NEXUS_ROUTE_TAIL_SKIP=4 NEXUS_ROUTE_TAIL_RESIDENCY=tier nexus-runtime serve ...
# Worst-case quality study (every expert treated as missing):
NEXUS_ROUTE_TAIL_SKIP=on NEXUS_ROUTE_TAIL_RESIDENCY=none nexus-runtime run model.gguf --prompt "..."
```

From Rust: `engine.set_route_tail(Some(RouteTailConfig { rank: None, residency: Residency::Os }))` before the
first MoE step; `engine.route_tail_stats()`.

## 5. Dependencies

No new crates. `libc` (already a dependency) for `mincore` on Unix.

## 6. Limitations and known risks

Measured in the cloud (4 vCPU, 15 GB RAM) on Granite 4.0 H Tiny Q4_K_M (64 experts, k = 6), 2026-12-13:

- **Quality, worst case** (`NEXUS_ROUTE_TAIL_RESIDENCY=none`: every tail expert dropped on every decode step):
  - Teacher forcing, 256-token prefix + 64 forced tokens (`examples/bsl13_route_fidelity.rs`): `on` (drop the 6th)
    mean KL 0.016, p99 0.128, top-1 87.5 %; R = 4 KL 0.049 / 0.43, 87.5 %; R = 3 KL 0.130 / 2.49, 82.8 %.
  - LiveCodeBench v6 smoke set, first 8 problems: pass@1 62.5 % -> 50.0 % (one problem lost) for both `on` and R = 4;
    1 and 0 of 8 completions identical. Too few problems to tell `on` from R = 4.
- **Real case** (`os` residency, process limited to 2.5 GB in a memory cgroup so the 4.2 GB model cannot stay
  cached; 48 tokens, one run each): `on` dropped 359 of 11,280 entries (3.2 %; 19 % of checked tail entries were
  missing), 2.52 tok/s vs 2.38-2.41 off (+5 %); R = 3 dropped 1,057 (9.4 %), 2.62 tok/s (+9-10 %). Granite's experts
  are small next to its Mamba and attention weights, so most disk reads are not experts. The case it is made for
  (600B-class MoE from disk) is the PC check BSL-PC-7.
- So: lossy, measurable quality cost even when only the 6th of 6 experts goes; keep it off unless memory forces
  disk reads and speed matters more than exact answers. Never a default.
- Batched serving (`NEXUS_BATCHING`) and models that run decode on the batched path are not changed.
- Residency by `mincore` is a snapshot: a page can be evicted between the check and the read (then it is simply
  read, as without the skip), or arrive just after (then the expert was dropped although it would have been cheap).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `route_tail ... dropped=0` | every tail expert was resident (model fits in RAM), or `tier` residency with the tier off | expected; the skip only acts under memory pressure |
| `NEXUS_ROUTE_TAIL_SKIP must be off, on or an integer 1..15; route tail skip stays off` | bad value | use one of the listed values |
| `NEXUS_ROUTE_TAIL_RESIDENCY=os needs a Unix system; use tier` | `os` on Windows | use `tier` with `NEXUS_EXPERT_TIER=1` |
| answers differ from the default | expected: the feature is lossy | turn it off for exact output |

## 8. Test evidence

- Unit tests `route_tail::tests` (switch parsing, Basalt's weight rank and tie rule, drop rule, residency of heap
  bytes).
- Archive with the LCB, fidelity and memory-cap runs: [HistoryTest/runs/2026-12-13_212103Z_basalt-wave5_410fced](../../HistoryTest/runs/2026-12-13_212103Z_basalt-wave5_410fced/RUN.md).
