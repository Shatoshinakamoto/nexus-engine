# Notes for 2026-12-12_130839Z_swarm_ca1a408

## 2026-12-12 13:09 UTC

The evidence script was a temporary file; its six commands, run in order from the repository root with CARGO_INCREMENTAL=0, are: cargo test -p nexus-swarm --lib; cargo test -p nexus-runtime --lib swarm_train_agg; cargo test -p nexus-runtime --test swarm_shard_ring_lab -- --nocapture; cargo test -p nexus-runtime --test swarm_stage_lab -- --nocapture; cargo test -p nexus-runtime --test nns_moe; cargo test -p nexus-runtime --test cube_moe_batch. Counts: 86 + 2 + 4 + 16 + 9 + 6 = 123 passed.
