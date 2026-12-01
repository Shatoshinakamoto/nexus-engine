# Passive and network training roadmap (NT)

Design and threat model: [`docs/architecture/network-training-design.md`](../architecture/network-training-design.md).
Owner request 2026-11-30: passive training and growth for `.nxm`, GGUF and safetensors models, and an opt-in public
network mode that shares trained updates over public STUN / NAT traversal, visible in the desktop app.

Rules for every row: off by default; growth caps (`growth_limits.rs`) enforced; data-only formats; tests archived in
`HistoryTest/`; docs updated in the same PR; no public networking before NT-01 to NT-04 are merged.

Status legend: `[x]` merged with the PR named, `[~]` in progress, `[ ]` not started.

| Id | Task | Acceptance (must be shown by a test) | Status |
|---|---|---|---|
| NT-00 | Design, threat model, this roadmap | Docs merged and linked from the indexes | `[x]` #334 |
| NT-01 | `.nxu` format: manifest, canonical JSON, Ed25519 signer, fail-closed verifier, CLI `update sign / verify / inspect`, `POST /v1/nexus/updates/verify` | Round trip; every refusal in design section 5.3 has a test (bad sig, wrong base, extra tensor, NaN, norm too big, unknown field, non-canonical bytes, expired, oversize header) | `[~]` library + CLI (`nxu.rs`, `update`); route, GGUF / `.nxm` bases pending |
| NT-02 | Fuzz target for the `.nxu` parser and verifier | `cargo fuzz` target builds; corpus run archived; no panic | `[x]` `fuzz_nxu_file`, `fuzz_nxu_signed` (incl. aggregator); 300 s each, no crash |
| NT-03 | Passive scheduler: per-model switch, idle / AC / daily budget gates, stop flag, growth-cap checks, keep-or-drop gate, signed generation output, `GET/POST /v1/nexus/training/passive`, CLI `passive` | Job refused over caps with state unchanged; preempted by a request; kept only when held-out improves; real run on a small native model | `[x]` NT-03a: policy, gate, `run_once`, keep rule, signed generations, CLI (`passive_train.rs`); NT-03b: server loop, preemption by a request, routes (`passive_scheduler.rs`). Real run on a small native MLP only; LLM bases wait for NT-07 |
| NT-04 | Local robust aggregator over `.nxu` files: effective-delta math, clipping, trimmed mean / median / Multi-Krum, trust weighting, re-factor to rank r | With 30 % crafted bad updates the result stays within bounds of the honest mean; unit tests per method | `[x]` `aggregate.rs`, `update aggregate` (measured on a test round; real-model rounds and canaries with NT-05) |
| NT-05 | `.nxm` adapter generations (linked), enable / disable / delete, provenance chain | Generation added and removed without touching the base; hashes checked on load | `[ ]` |
| NT-06 | DP-SGD in the trainer (per-example clip + Gaussian noise) and an RDP accountant; `require_dp` for sharing | Accountant matches a reference implementation on fixed inputs; non-DP adapter refused for sharing | `[ ]` |
| NT-07 | Native LoRA training for transformer LLMs (GGUF / safetensors / `.nxm`), reusing the native runtime thread's kernels; GGUF LoRA export | Loss falls on a real small model; adapter loads in the native runtime; held-out gate passes | `[ ]` |
| NT-08 | Network N1: identity key, signed adverts (`service: nexus-train`), signed STUN list, `p2preach` helper under the supervisor, `have / want / chunk / verdict`, rate limits, inbox quarantine, `GET /v1/nexus/network/*`, CLI `net` | Two-node lab exchange through a relay and through hole punching; every message bound tested; consent required | `[ ]` Rewired 2026-12-01: runs over the NEXUS swarm transport (`SWM-14` in [PEER-SWARM-PLAN.md](PEER-SWARM-PLAN.md)), not P2P-AI or `p2preach` (`SWM-D1`) |
| NT-09 | Desktop: Training card and Network view (peers, topics, feed, traffic, public view, kill switch, consent screen) | UI tests; claude-rust parity; consent saving audited | `[ ]` |
| NT-10 | Public mode beta: project directory entry, Sybil controls (new-key caps, reputation, optional proof-of-work, trusted-peers mode) | Cloud + PC (A:) dual run; adversarial lab with Sybil and poisoning peers archived | `[ ]` |
| NT-11 | Native Rust reach (STUN, punch, relay client) replacing the helper | Passes the shared P2P-AI protocol vectors; same lab results as NT-08 | `[ ]` Absorbed 2026-12-01 by `SWM-1`, `SWM-6`, `SWM-12` ([PEER-SWARM-PLAN.md](PEER-SWARM-PLAN.md)); NEXUS no longer uses P2P-AI vectors or helpers at run time |
| NT-12 | Research: secure aggregation, verifiable training, DiLoCo-style larger deltas, vision / audio adapters | Research notes with measured results; nothing shipped without its own row | `[ ]` |
| NT-13 | Lossless compressed `.nxu` transport (byte-shuffle + pure-Rust codec, exact-size wrapper, bomb caps) and delta-vs-previous-round encoding (design 17.3) | Round trip exact; declared-size lie, oversize and trailing bytes refused before or during decode; measured ratio archived | `[x]` `nxu_wire.rs`, `update pack/unpack`, `fuzz_nxz`; 1.44x shuffle+deflate, a second pass gains nothing, round delta 592 B vs 278 KB on the test ([feature](../features/compressed-updates.md)) |
| NT-14 | 600B-class adapters: DeepSeek MLA target names in the allow-list, expert-sliced updates, aggregation per expert (design 17.1) | MLA and per-expert `.nxu` verify against a real `.nxm` / safetensors header; wire size of a real 600B adapter measured | `[~]` NT-14a (#344): MLA names, per-target aggregation of expert slices; NT-14b: factored aggregation (600B-size targets never expanded); real DeepSeek MLA adapter measured 2026-11-30 (runtime #367, [run](../../HistoryTest/runs/2026-11-30_224241Z_runtime-deepseek-train_dac2058/RUN.md)): DeepSeek-Coder-V2-Lite, rank 8, 189 allow-listed targets, 6.9 M params, signed BF16 `.nxu` 13.8 MB that verifies; 671B estimated from shapes at about 126 MB BF16 (488 targets); a real 671B training run is still to do |
| NT-15 | Per-model automatic training settings: learning-rate sweep, refinement over time, norm-cap-safe rate bound (owner ask 2026-11-30) | Tuner tested on synthetic and real passive runs; tampered profile clamped; LLM trainer uses it | `[x]` tuner + passive (MLP) integration, #374 ([feature](../features/auto-tuning.md)); `train-lora --lr auto` #375 (runtime thread): 3 runs on Qwen 2.5 0.5B all improved, probe 4e-5 → 1.06e-4 → 2.83e-4, max weight change 1.05 % ([run](../../HistoryTest/runs/2026-12-01_003752Z_runtime-training_9248539/RUN.md)) |

## Related threads (do not duplicate)

- **Build full native NEXUS runtime**: native inference for all model types. NT-07 depends on its kernels.
- **Add new sweep modes to sliced runtime**: sliced execution; passive jobs must respect its memory arbiter.
- Growth limits (PR #332): the caps every row above must enforce.
