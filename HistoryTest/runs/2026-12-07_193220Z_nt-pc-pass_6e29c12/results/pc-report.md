# Network-training PC pass, 2026-12-07 (PC: AMD Ryzen 9 5900X, Windows, CPU only; origin/main 6e29c127)
Outputs kept on the PC in A:\nexus-tests\nt-pass. No commits, installs, GPU or admin changes.

1. Build: cargo build --release -p nexus-runtime, 3 min 4 s, exit 0. cargo check --workspace --all-targets: 0 errors, 8 warnings.
2. NT-14 re-verify: update verify nt14.nxu --base deepseek-v3-671b.nexus -> ok true, 388 s; key fc796ca8f1402cad,
   rank 8, 488 targets, max rel_norm 0.0096, body a160b175...13e6; valid until 2026-12-13 21:50 UTC. update inspect exit 0.
3. Replay on the PC: SmolVLM 256M Q8_0 (sha256 2a31195d...5e65), rows.jsonl (sha256 fcbe4d25...33fa), 20 steps, batch 2,
   rank 8, lr 5e-4, f32: first_loss 2.929802417755127, last_loss 0.0019653593190014362, 16.6 s, body 346b9167...db74.
   update replay --receipt on the PC: ok true (same body), 16.9 s.
   Cross-machine: the same command in the cloud (Intel Xeon @ 2.10GHz, Linux) gives first_loss 2.9298031330108643,
   last_loss 0.0019653551280498505, body 8b304123...0db5. NOT bit-identical across these two machines.
4. tests/real/runtime/test_network_serve_real.py: 1 passed in 367 s (Qwen 2.5 0.5B .nexus, NEXUS_REAL_REQUIRE=1):
   3 DP senders published 1 each, receiver accepted 3, refused 0, strikes 0, 1 round; merged update eps 2.076, rank 8,
   168 targets. The non-DP node published 0 (it published 1 on 2026-12-05, against require_dp; now correct).
5. Qwen2-VL 2B gguf-direct, 128x128 icon: "The image depicts a stylized icon that resembles a lightning bolt. The icon is
   set against a gradient background ..." (accurate), ttft 768 ms, 12.8 tok/s CPU avx2, exit 0.
