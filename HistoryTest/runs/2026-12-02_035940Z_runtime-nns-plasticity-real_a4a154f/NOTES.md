# Notes for 2026-12-02_035940Z_runtime-nns-plasticity-real_a4a154f

## 2026-12-02 04:31 UTC

Ran on the uncommitted working tree that became a4a154fe, before one later change: the write's post factor now reads the output-head row instead of token_embedding. For Qwen2.5 0.5B (tied head, no embedding scale) the two vectors are identical, so these numbers hold.
