# NT-12 research: secure aggregation for network training (measured, 2026-12-06)

Roadmap row: `NT-12` in [`roadmap/NETWORK-TRAINING-ROADMAP.md`](../roadmap/NETWORK-TRAINING-ROADMAP.md).
Design context: [`architecture/network-training-design.md`](../architecture/network-training-design.md) sections 7.2 (robust aggregation) and 9 (privacy).
Status: **research only. Nothing ships from this page.** A shipped feature would need its own roadmap row.

## 1. Question

Secure aggregation (Bonawitz et al., 2017, *Practical Secure Aggregation for Privacy-Preserving Machine Learning*)
lets a group of peers publish only the **sum** of their updates, so nobody sees any one peer's adapter. Would it fit
NEXUS network training, what would it cost at the adapter sizes we really train, and what would it break?

## 2. How it was measured

Lab: [`crates/nexus-runtime/examples/nt12_secure_agg_lab.rs`](../../crates/nexus-runtime/examples/nt12_secure_agg_lab.rs)
(test tooling only, one file from removal; no new dependency: `ring` 0.17.14 already in the tree).

- **Masking:** each pair of clients agrees a fresh X25519 secret, HKDF-SHA256 turns it into a one-round ChaCha20 key,
  and its keystream is the pair's mask. Client `i` adds the masks it shares with higher ids and subtracts the ones
  with lower ids, in wrapping `u32` fixed point (values clipped to [-1, 1], scale 2^27 for 10 clients so the sum
  cannot overflow the signed range). The server adds the masked vectors and the masks cancel.
- **Robustness:** the same honest and poisoned updates go to the shipped `aggregate::aggregate` (trimmed mean,
  median, Multi-Krum) and to a plain mean, which is all a secure-aggregation server can compute. Error is measured
  against the mean of the honest updates only. 10 clients, 32 x 32 dense target, honest = shared direction + noise.

Run: [`HistoryTest/runs/2026-12-06_201204Z_nt12-secure-agg_3146d2b`](../../HistoryTest/runs/2026-12-06_201204Z_nt12-secure-agg_3146d2b/RUN.md)
(cloud box, 4 cores, release build).

## 3. Results

### 3.1 Exactness (10 clients, 1,048,576 values each)

| Check | Result |
|---|---|
| Unmasked sum equals the plain fixed-point sum, bit for bit | **yes** |
| Largest error against the `f64` sum | 3.2e-8 (fixed-point rounding only) |
| One masked vector's mean word / 2^31 (uniform = 1.0) | 0.9998 |

### 3.2 Cost per round (10 clients)

| Adapter | Params | Client masking time | Server add per client | Wire per client (masked `u32`) | Wire today (BF16 `.nxu` payload) |
|---|---|---|---|---|---|
| DeepSeek-Coder-V2-Lite, rank 8 (measured adapter) | 6.9 M | 0.61 s | 21 ms | 27.6 MB | 13.8 MB |
| DeepSeek-V3 671B, full roles, rank 8 (NT-14) | 63.2 M | 5.8 s | 223 ms | 252.7 MB | 126.4 MB |

Client masking grows with `(clients - 1) x params` (2.27 GB of keystream per client for the 671B adapter at 10
clients), so 50 clients would be about 30 s per client per round: still small next to a training step that takes
about 46 minutes on the PC (NT-14 step 1: 2,745 s). The real costs are elsewhere:

- **Wire size doubles.** Masked values must be fixed-point integers (32 bits here) and cannot be compressed, because
  they look uniformly random. Today's `.nxu` is BF16 and `.nxz` shuffle + deflate saves another 1.44x and round deltas
  much more (NT-13). Masking loses all of that: about 2.9x more bytes than a compressed update.
- **Every round needs a fixed cohort online at once.** Each client needs every other client's key advert before it
  can mask, and any client that drops after masking leaves masks that do not cancel. The full protocol fixes that
  with Shamir shares of each pair seed and a second online round (not built here). That fits a data-centre
  federation, not a swarm of desktops that come and go.

### 3.3 Robustness: relative error against the honest mean (10 clients)

| Attack | Plain mean (all secure aggregation can do) | Trimmed mean 20 % | Median | Multi-Krum (f = poisoned) |
|---|---|---|---|---|
| 2 poisoned, 20x scaled sign flip | **4.13** | 0.18 | 0.19 | 0.003 |
| 2 poisoned, same-norm sign flip | 0.40 | 0.18 | 0.19 | 0.009 |
| 3 poisoned, same-norm sign flip | 0.59 | 0.43 | 0.28 | 0.011 |

Two poisoned peers out of ten push the plain mean 4x further from the honest mean than the size of the honest mean
itself. The shipped combiners, which need to see each update, hold it to 0.3 % to 18 %.

## 4. Conclusion and recommendation

**Do not add secure aggregation to public network training.** In NEXUS's open swarm it would:

1. Remove every defence in design section 7.2 (median-norm clipping, trust weights, Multi-Krum, trimmed mean) because
   the server sees only the sum. The lab shows that is the difference between 0.3 % and 413 % error under a
   two-peer attack. Restoring per-update checks under masking needs zero-knowledge range or norm proofs per update,
   which is far heavier research and not in any audited Rust crate we use.
2. Clash with the signed `.nxu` model: each update is signed, verified against the local base, quarantined and
   given strikes for provable faults (NT-08). A masked share cannot be verified on its own.
3. Double the bytes and remove compression.
4. Need fixed online cohorts and a dropout-recovery round.

Privacy of each peer's data is already handled by **differential privacy** (NT-06: DP-SGD with an RDP accountant
and the per-data privacy ledger), which works on each update before it leaves the machine and keeps every server-side
defence. That stays the recommended route.

Where secure aggregation could still fit later: a **closed group** of known, always-online nodes (for example one
person's own machines or a lab) that trust each other not to poison and want to hide individual updates from an
outside aggregator. That would be a separate opt-in mode with its own roadmap row, and would still need dropout
recovery and authenticated key adverts.

## 5. How it is secure (the lab itself)

- Keys from `ring::rand::SystemRandom` (CSPRNG, NIST SC-13); X25519 + HKDF-SHA256 + ChaCha20 from `ring` 0.17.14.
- Each ChaCha20 key is derived per pair per round and used for one mask only, so its fixed nonce is never reused
  under a key (CWE-323).
- Values are clipped before fixed-point scaling and the scale keeps the sum inside 31 bits (CWE-190).
- Client counts and sizes from the command line are clamped (CWE-400). No network, no files written.
- Test data comes from a non-cryptographic generator that is never used for keys.

## 6. Limits of this study

- Dense 32 x 32 target and synthetic updates for Part B; real adapters were not poisoned here.
- Dropout recovery, key authentication and range proofs were not built, so the costs above are lower bounds.
- One cloud machine; masking time scales with CPU speed and with the number of clients.

## 7. Remaining NT-12 items

Verifiable training, DiLoCo-style larger deltas, and vision / audio adapters are still open research items on the
roadmap row.

## 8. Reproduce

```bash
cargo run --release -p nexus-runtime --example nt12_secure_agg_lab -- 10
```
