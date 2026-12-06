# third_party/

Licence texts of upstream projects whose code NEXUS Engine reimplements or
includes. Nothing in this folder is compiled or read by the product; it exists
so that the licence conditions (for example the MIT condition that "the above
copyright notice and this permission notice shall be included") travel with the
source and with every release archive.

| File | Upstream | Licence | Why it is here | Added |
|---|---|---|---|---|
| [`licenses/llama.cpp-ggml-MIT.txt`](licenses/llama.cpp-ggml-MIT.txt) | <https://github.com/ggml-org/llama.cpp> (`LICENSE`, fetched 2026-11-30, unchanged) | MIT | GGML block dequantizers, ternary quantizers and type tables are reimplemented from the ggml reference code (see `NOTICE`, `CREDITS.md` §3) | 2026-11-30 |
| [`licenses/9router-MIT.txt`](licenses/9router-MIT.txt) | <https://github.com/decolua/9router> (`LICENSE`, v0.5.128, fetched 2026-12-06, unchanged) | MIT | `crates/nexus-router9` reimplements 9router's routing (combos, fallback, round robin, smart switch, fusion, format translation) in Rust, and `registry/router9-providers.json` is derived from its provider list (see `NOTICE`, `CREDITS.md` §3) | 2026-12-06 |

Rules for this folder: [`docs/files/credits-and-citations.md`](../docs/files/credits-and-citations.md).
Copy a licence text unchanged from the upstream repository; never edit it.
