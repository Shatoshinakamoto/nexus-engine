# third_party/

Licence texts of upstream projects whose code NEXUS Engine reimplements or
includes, and (since 2026-12-12) the vendored fast-anything fork in
[`fast-anything/`](fast-anything/), pinned in
[`fast-anything.UPSTREAM.json`](fast-anything.UPSTREAM.json) and excluded from the
root Cargo workspace, and the pinned agency-agents roster in `agency-agents/`
(Markdown agent files read as data by `nexus-catdb roles import`, pinned in
[`agency-agents.UPSTREAM.json`](agency-agents.UPSTREAM.json)). Nothing else in this
folder is compiled or read by the product; the licence texts exist
so that the licence conditions (for example the MIT condition that "the above
copyright notice and this permission notice shall be included") travel with the
source and with every release archive.

| File | Upstream | Licence | Why it is here | Added |
|---|---|---|---|---|
| [`licenses/llama.cpp-ggml-MIT.txt`](licenses/llama.cpp-ggml-MIT.txt) | <https://github.com/ggml-org/llama.cpp> (`LICENSE`, fetched 2026-11-30, unchanged) | MIT | GGML block dequantizers, ternary quantizers and type tables are reimplemented from the ggml reference code (see `NOTICE`, `CREDITS.md` §3) | 2026-11-30 |
| [`licenses/9router-MIT.txt`](licenses/9router-MIT.txt) | <https://github.com/decolua/9router> (`LICENSE`, v0.5.128, fetched 2026-12-06, unchanged) | MIT | `crates/nexus-router9` reimplements 9router's routing (combos, fallback, round robin, smart switch, fusion, format translation) in Rust, and `registry/router9-providers.json` is derived from its provider list (see `NOTICE`, `CREDITS.md` §3) | 2026-12-06 |
| [`licenses/fast-anything-MIT.txt`](licenses/fast-anything-MIT.txt), [`licenses/fast-anything-Apache-2.0.txt`](licenses/fast-anything-Apache-2.0.txt) | <https://github.com/EL4CTEO/fast-anything> (`LICENSE-MIT`, `LICENSE-APACHE` at commit `b72f9e1`, v1.8.2, fetched 2026-12-12, unchanged) | MIT OR Apache-2.0 | [`fast-anything/`](fast-anything/) is a vendored, pinned fork of the whole upstream tree (owner 2026-12-12: include it natively, keep a constant fork); the same texts also sit unchanged inside that folder. Synced by `scripts/vendor/fast_anything_sync.py` (see `NOTICE`, `CREDITS.md` §5) | 2026-12-12 |
| [`licenses/agency-agents-MIT.txt`](licenses/agency-agents-MIT.txt) | <https://github.com/msitarzewski/agency-agents> (`LICENSE` at commit `dca2ec4`, fetched 2026-12-12, unchanged) | MIT | `agency-agents/` is a pinned, unmodified copy of the agent files, `divisions.json` and `LICENSE` (NTI-12), imported as role profiles; the same text also sits inside that folder. Synced by `scripts/vendor/agency_agents_sync.py` (see `NOTICE`, `CREDITS.md` §5) | 2026-12-12 |
| [`licenses/basalt-MIT.txt`](licenses/basalt-MIT.txt) | <https://github.com/jesdga95/basalt> (`LICENSE` at commit `2b9ba7f`, fetched 2026-12-12, unchanged; SHA-256 `93e7240a…` matches the pin) | MIT | BSL-1/2 suffix drafter + draft policy (`crates/nexus-runtime/src/spec_suffix.rs`) and BSL-5 epoch claims (`spin_pool_epoch.rs`) reimplement Basalt designs in Rust (see `NOTICE`, `CREDITS.md` §2) | 2026-12-13 |
| [`basalt.UPSTREAM.json`](basalt.UPSTREAM.json) | <https://github.com/jesdga95/basalt> (commit `2b9ba7f`, checked 2026-12-12) | MIT | Tracking record (no Basalt code is vendored; BSL-1/2/5 designs reimplemented 2026-12-13, licence text in [`licenses/basalt-MIT.txt`](licenses/basalt-MIT.txt)): pinned commit, licence hashes, watched paths per `BSL` item and the `taken` list for [`docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md`](../docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md). Checked by `scripts/upstream/basalt_upstream.py`. | 2026-12-12 |

Rules for this folder: [`docs/files/credits-and-citations.md`](../docs/files/credits-and-citations.md).
Copy a licence text unchanged from the upstream repository; never edit it.
