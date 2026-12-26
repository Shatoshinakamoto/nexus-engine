# Decaying hot-expert tier and expert profile (`BSL-9`, `BSL-10`, `BSL-12`)

Opt-in MoE placement from the [Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md), in
`crates/nexus-runtime/src/expert_tier.rs`. The policy follows Basalt's `include/basalt/core/tier_policy.hpp` and its
expert profile (MIT, Jesús Gulfo, commit `2b9ba7f`). Basalt moves experts between GPU, pinned RAM and the file; NEXUS
steers the OS page cache of a CPU memory map instead. No code was copied.

## Overview

A mixture-of-experts model reads only a few experts per layer for each token. When the model is larger than RAM, it
runs from a memory map and the OS decides which expert pages stay in memory. Two older answers exist:
the DRV-5 hot cache (`NEXUS_HOT_EXPERT_CACHE`) copies an expert on its third read and never forgets it, and NNS-9
elastic precision runs cold experts from a 2-bit copy. BSL-9 adds a third, exact one: a small *decaying* set of hot
experts per layer whose pages are kept, while the pages of every other expert are handed back to the OS right after
use. BSL-10 fills that set at load from a profile of a previous run. BSL-12 is the batch-size estimate for spilled
MoE models (how many distinct experts a batch reads).

Results never change: the tier only decides which pages are kept. The same token ids were produced with and without
it (80 tokens, Granite 4 Tiny, tier + profile + releases on).

## How it works

```mermaid
flowchart LR
  R[router picks k experts of layer L] --> O[prefetch_experts: tier.observe]
  O -->|member| H[hit: pages kept]
  O -->|not a member| M[use count + 1; promote after N uses]
  M -->|layer full| V[victim: fewest lookups, then oldest; never a busy expert]
  O --> X[last step's cold experts not routed again + demoted members]
  X --> D[madvise DONTNEED / VirtualUnlock on file-backed pages only]
```

- **Admission (BSL-9).** An expert outside the tier earns a place after `NEXUS_EXPERT_TIER_PROMOTE` uses (default 1).
  Use counts and lookup counts halve every `NEXUS_EXPERT_TIER_HALF_LIFE` routing steps of the layer (default 32).
- **Victims.** A full layer gives up the member with the fewest lookups (capped at 15), ties to the one used longest
  ago, and only if it gives way before the newcomer. An expert the current step routes to is never given up.
- **Places.** `NEXUS_EXPERT_TIER_MB` is split evenly over the MoE layers; each place is one expert's gate + up + down
  bytes in that layer.
- **Release.** At each routing step of a layer, experts that were used from the file at the previous step and are not
  routed again, and members just given up, get their pages handed back (`NEXUS_EXPERT_TIER_RELEASE=0` keeps only the
  counts, for A/B runs).
- **Profile (BSL-10).** `NEXUS_EXPERT_TRACE=<new file>` writes one line per routing step (`layer e1 e2 ...`).
  `scripts/research/bsl10_profile.py` ranks each layer's experts by routing frequency into a
  `nexus-expert-profile-v1` JSON file. `NEXUS_EXPERT_PROFILE=<file>` seeds the tier with the top experts at load.
  NEXUS keeps the profile as a separate file instead of a new `.nxm` section (no format change).
- **Union estimate (BSL-12).** `batch_width::moe_union_experts(E, k, R) = E (1 - (1 - k/E)^R)` is the expected number
  of distinct experts one layer reads for R batch rows; `moe_spilled_batch_cap` gives the widest batch where one more row
  still saves at least a given share of expert reads per row.
- Counters: `nexus-runtime run` prints an `expert_tier ...` line; `GET /api/ps` shows `nexus_serving.expert_tier`.

### Measured (cloud, 4 vCPU, 2026-12-13)

Trace replay (`crates/nexus-runtime/examples/bsl9_tier_replay.rs`, the engine's own `TierPolicy`), Granite 4.0 H Tiny
(64 experts, top-6, 40 layers). Hit rate = share of routed experts found among the kept ones, same places per layer.
Profile built from 4 other prompts (held out).

| Places / layer | LRU | DRV-5 | BSL-9 (1, 32) | BSL-9 + profile | BSL-9 Basalt values (12, 128) | + profile |
|---|---|---|---|---|---|---|
| 6, four short answers | 0.482 | 0.125 | 0.437 | 0.437 | 0.361 | 0.368 |
| 12, four short answers | 0.650 | 0.252 | 0.615 | 0.615 | 0.492 | 0.510 |
| 24, four short answers | 0.826 | 0.450 | 0.814 | 0.816 | 0.653 | 0.702 |
| 6, one 950-token answer | 0.490 | 0.125 | 0.505 | 0.505 | 0.447 | 0.451 |
| 12, one 950-token answer | 0.670 | 0.272 | 0.697 | 0.698 | 0.633 | 0.644 |
| 24, one 950-token answer | 0.851 | 0.518 | 0.864 | 0.865 | 0.787 | 0.814 |

- BSL-9 keeps 2-4x more of the routed experts than DRV-5's never-forget rule at the same RAM.
- Against plain LRU (roughly what the OS page cache does) it wins on one long answer (+1.3 to +2.7 points) and loses
  after topic switches (-1 to -4.5 points). The profile adds little at the NEXUS defaults (+0.3 points) and 5-8 points
  at Basalt's slower values.
- Wall time under a 2,500 MB memory cap (cgroup, caches dropped): tier on/off within noise (3.47-4.10 tok/s, major
  faults within 6 %). On Linux `MADV_DONTNEED` on a file map only unmaps the pages; the page cache keeps them under its
  own LRU. Detail: `HistoryTest/runs/2026-12-13_145732Z_basalt-wave3_81a0c1a`.
- Union curve vs real routing (8 prompts batched): real unions are 5-10 % below the formula (R = 8: 31.2 vs 34.9), so
  the formula is a safe upper bound.

Verdict: kept as an opt-in switch (placement only, no accuracy change, a clear win over DRV-5's admission rule); the
default stays off until the owner's PC shows a wall-time gain on a model larger than RAM (BSL-PC-3).

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Zeroing weights by advising RAM buffers away | Pages are released only for tensors `tensor_is_file_backed` confirms are in a read-only file map, via `tensor_file_bytes` (never a DRV-5 copy); the tier refuses to start beside DRV-5 copies or NNS-9 | CWE-119, CWE-1188 |
| Memory growth | Per-layer arrays sized from the model's own expert count; trace stops after 20 M lines; profile read up to 4 MiB | CWE-400, NIST SC-5 |
| Bad or hostile profile | Strict JSON schema (format tag, known keys, numeric layer keys, whole-number ids), ids range-checked before indexing | CWE-20, CWE-129 |
| Overwriting files through the trace | `create_new` (refuses existing paths and a planted final symlink), mode 0600 on Unix; the profile script uses `O_EXCL` | CWE-73, CWE-59 |
| Leaking prompts through metrics | Counters hold numbers only; the trace holds layer and expert ids only (no tokens, no text) | CWE-200 |
| Bad switch values | Allow-lists and ranges; a bad value turns the feature off with one log line | CWE-20, NIST SI-10 |

## How to use it

```bash
# 1. Record a routing trace of a typical session (file must not exist yet).
NEXUS_EXPERT_TRACE=/tmp/route.txt nexus-runtime run model.gguf --prompt "..." --chat --max-tokens 400

# 2. Build a profile from one or more traces.
python3 -I scripts/research/bsl10_profile.py --out /tmp/profile.json /tmp/route.txt

# 3. Run with the tier (2 GiB of expert pages kept) and the profile.
NEXUS_EXPERT_TIER=1 NEXUS_EXPERT_TIER_MB=2048 NEXUS_EXPERT_PROFILE=/tmp/profile.json \
  nexus-runtime serve --models-dir ./models

# 4. Replay a trace through LRU / DRV-5 / BSL-9 offline.
cargo run --release -p nexus-runtime --example bsl9_tier_replay -- \
  --trace /tmp/route.txt --profile-trace /tmp/other-route.txt --slots 6,12,24 --promote 1 --half-life 32
```

| Variable | Default | Allowed | Meaning |
|---|---|---|---|
| `NEXUS_EXPERT_TIER` | off | `1`/`on`/`true` | Turns the tier on |
| `NEXUS_EXPERT_TIER_MB` | a quarter of RAM | 64..=16,777,216 MiB, or a size with its unit (`8GiB`) | Expert bytes kept across all MoE layers |
| `NEXUS_EXPERT_TIER_PROMOTE` | 1 | 1..=1000 | Uses that earn a place (Basalt: 12) |
| `NEXUS_EXPERT_TIER_HALF_LIFE` | 32 | 0..=1,000,000 (0 = never) | Routing steps per halving (Basalt: 128) |
| `NEXUS_EXPERT_TIER_RELEASE` | `cold` | `cold`, `0`/`off` | Hand back pages outside the tier, or count only |
| `NEXUS_EXPERT_PROFILE` | unset | path | BSL-10 profile to seed the tier |
| `NEXUS_EXPERT_TRACE` | unset | new file path | Write the routing trace |

## Dependencies

std and `serde_json` (already in the workspace). No new crates; nothing to CVE-check beyond the existing lockfile.

## Limitations & known risks

- No wall-time gain was measured in the cloud; the value depends on a model larger than RAM on a fast drive.
- Release on Linux unmaps pages but does not drop them from the page cache; the OS still decides eviction.
- Only per-expert tensors (`expert.{e}.gate_proj` etc.) are tracked; fused expert slabs (Gemma 4) are skipped.
- BSL-12 is an estimate and a pure function; the batching scheduler does not apply the cap yet (needs a spilled MoE
  serving run on the PC).
- Not combined with DRV-5 or NNS-9 (refused with a log line).

## Troubleshooting

| Message | Fix |
|---|---|
| `NEXUS_EXPERT_TIER ignored: DRV-5 hot copies or NNS-9 elastic precision are on` | Turn off `NEXUS_HOT_EXPERT_CACHE` / `NEXUS_NNS_ELASTIC` |
| `NEXUS_EXPERT_TIER ignored: NEXUS_EXPERT_TIER_MB must be a size of 64..=16777216 MiB` | Use a whole number of MiB in range, or a size such as `8GiB` |
| `NEXUS_EXPERT_TRACE ignored: the file could not be created` | The file must not exist yet; pick a new name |
| `NEXUS_EXPERT_PROFILE ignored: profile format must be nexus-expert-profile-v1` | Rebuild the profile with `bsl10_profile.py` |
| `expert tier on: 0 places` | The model has no per-expert tensors, or the budget is smaller than one expert per layer |
