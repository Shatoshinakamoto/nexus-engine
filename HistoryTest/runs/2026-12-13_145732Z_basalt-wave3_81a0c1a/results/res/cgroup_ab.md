# BSL-9 wall-time A/B under a memory cap (cloud, 2026-12-13)

Granite 4.0 H Tiny Q4_K_M (4.2 GB file, 40 MoE layers x 64 experts, top-6), `NEXUS_KQUANT_NATIVE=1`, run inside a cgroup v1
memory cap of 2,500 MB (page cache charged to it), caches dropped before each run, 120 generated tokens, same prompt.
`pgmajfault` = increase of the cgroup counter during that run.

| Run | Settings | tok/s | major faults | tier hits / misses | released |
|---|---|---|---|---|---|
| 1 | tier off | 3.88 | ~73,000 | - | - |
| 2 | tier 1,400 MiB (1,000 places), promote 1, half-life 32, release cold | 3.72 | ~75,000 | 33,673 / 6,887 | 7.8 GB of mappings |
| 3 | same, `NEXUS_EXPERT_TIER_RELEASE=0` (counts only) | 4.10 | ~74,000 | 33,673 / 6,887 | 0 |
| 4 | tier 900 MiB (640 places), release cold | 3.89 | ~77,500 | 29,370 / 11,190 | 13.0 GB of mappings |
| 5 | tier off (repeat) | 3.47 | ~74,000 | - | - |

Verdict: no measurable change (faults within 6 %, tok/s inside the 3.5-4.1 noise band of the two "off" runs). On Linux
`MADV_DONTNEED` on a file map only unmaps pages; they stay in the page cache, whose own LRU already behaves like the
`lru` row of the replay. The tier stays opt-in; the PC (Windows `VirtualUnlock`, 671B slices on NVMe) is where a
model really larger than RAM can show a difference (BSL-PC-3).
Exactness: 80 tokens with the tier + a BSL-10 profile + releases on (400 MiB, 260 places) = token ids identical to off
(`off.ids`, `tier.ids`).
