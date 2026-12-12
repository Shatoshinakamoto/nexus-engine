# Notes for 2026-12-12_134431Z_runtime-mirage_b8e8264

## 2026-12-12 13:44 UTC

cargo build --release -p nexus-runtime needed RUST_MIN_STACK=67108864: without it rustc 1.99.1 crashed twice with 0xC0000005 on candle-transformers 0.11.1; with it the build finished. nexus-mirage itself had built.
