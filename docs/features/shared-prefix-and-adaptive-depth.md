# Shared-Prefix GQA, KV Page Selection & Adaptive Depth Helpers (`LAT-10`, `RTM-10`, `SWP-R6`, `SWP-W1/W2/W3/W5`)

## Overview

Two pure Rust helper modules add opt-in attention and adaptive-depth building blocks without altering existing default decode paths:

1. `crates/nexus-runtime/src/shared_prefix_gqa.rs`:
   - `gqa_group_scores` (`LAT-10`): scores all query heads of one KV head against one loaded key row.
   - `hydragen_lse_merge` (`RTM-10`): numerically stable log-sum-exp merge of shared-prefix and suffix attention outputs.
   - `quest_select_pages` (`SWP-R6`): query-aware KV page selection via min/max key bounding boxes.
2. `crates/nexus-runtime/src/adaptive_depth.rs`:
   - `calm_should_exit` (`SWP-W1`): calibrated early-exit gate honoring a minimum layer floor.
   - `layerskip_verify` (`SWP-W2`): self-speculative prefix verifier.
   - `mod_select_tokens` (`SWP-W3`): deterministic Mixture-of-Depths top-k routing mask.
   - `moe_prefetch_plan` (`SWP-W5`): RAM-budget-capped next-layer MoE expert prefetch planner.

## How it is secure

- **Input validation & numerical safety (`CWE-20`, `CWE-369`, `NIST SP 800-53 SI-10`, `OWASP ASVS L2 V5.1`)**: every routine fails closed on empty slices, dimension mismatches, zero group sizes, and non-finite (`NaN`/`inf`) values.
- **Resource bounds (`CWE-400`, `NIST SP 800-53 SC-5`)**: `moe_prefetch_plan` caps prefetched experts strictly within `ram_budget_bytes / bytes_per_expert`, and `quest_select_pages` bounds returned pages to `top_k.min(pages.len())`.

## How it works

`gqa_group_scores` reuses each key row across `group_size` query heads with `1 / sqrt(head_dim)` scaling. `hydragen_lse_merge` subtracts `max(prefix_lse, suffix_lse)` before exponentiation to avoid overflow. `quest_select_pages` computes `sum_d max(q[d] * min_k[d], q[d] * max_k[d])` and breaks ties deterministically by ascending `page_id`. `adaptive_depth` helpers enforce deterministic tie-breaking and refuse unsafe early exits at floor or final layers.

## How to use it

Call these opt-in functions directly from custom decode/sweep schedulers once benchmarked on target models (`CCR-5`).

## Dependencies

Workspace `std` and `thiserror` only. Zero new crates.

## Limitations

These are tested library surfaces; live engine-loop wiring and cold/warm latency measurements remain pending benchmark verification (`CCR-5`).

## Troubleshooting

- **`NonFinite` / `InvalidThreshold`**: Check inputs for `NaN`, `inf`, or ratios outside `(0, 1]`.
- **`DimensionMismatch`**: Verify `queries.len() == group_size * key_row.len()` and page bound slices match `query.len()`.
- **`InvalidBudget`**: Ensure `bytes_per_expert > 0` before calling `moe_prefetch_plan`.
