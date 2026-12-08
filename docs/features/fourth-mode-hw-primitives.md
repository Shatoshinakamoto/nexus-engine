# Fourth mode hardware primitives and remaining Domain I-II rows

Added 2026-12-08 (thread "Build fourth-mode slice swarms and sweeps", continued for the owner's "zero items
remaining" request). Everything here is **opt-in**: nothing in the default runtime path calls it.

## 1. Overview

Fourth mode (the `M x #B` slice runtime, see [fourth-mode-swarm-sweeps.md](fourth-mode-swarm-sweeps.md)) promised
a set of capabilities that need real operating-system features: kernel I/O rings, page-cache bypass,
user-space page-fault handling, shared memory between processes, thermal and battery sensors, and segment
encryption. This page covers the code that provides them and the Domain I-II rows it closes:

| Row | What it is | Where |
|---|---|---|
| CAP-005 | Per-4 KB-page Merkle tree with **both** SHA-256 and BLAKE3 leaves, Ed25519-signed roots stored as SEG 7 `nexus.integrity.merkle`, verify each page once on first page-in | `fourth_mode_hw.rs` `MerkleTree4k`, `SignedMerkleRoots`, `VerifiedPager` |
| CAP-010 | Double-buffered ring arena: io_uring (Linux), IoRing (Windows 11), reader thread (fallback); slice k+1 loads while slice k computes | `nexus-fm-sys/src/arena.rs`, `fourth_mode_hw::double_buffered_pass` |
| CAP-023 | EMA activation-velocity pinning for a semantic clause, measured against plain LRU | `MomentumPinCache`, `lru_hits` |
| CAP-026 | `.nxwarm` page-aligned image of the hot trunk + router tables, opened by mmap in < 25 ms (140 MiB measured) and verified lazily per page | `write_nxwarm`, `NxWarm` |
| CAP-033 | Hot trunk published once in read-only shared memory (POSIX shm / Windows FileMapping); a second process attaches with zero private pages | `nexus-fm-sys/src/shm.rs`, `SharedTrunk` |
| CAP-035 | Thermal + battery duty-cycle governor over real sysfs readings (78 C limit, 25 W battery budget) | `nexus-fm-sys/src/sensors.rs`, `DutyCycleGovernor` |
| CAP-036 | Wear guard: read-only base cells evict with zero storage writes (measured via `/proc/self/io`); the only writable state goes to a preallocated reservation | `WearGuard`, `evict_base_pages_write_bytes` |
| CAP-049 | Red / blue / verifier / judge quorum with a fixed constitution | `fourth_mode_sweep_finish.rs` `AdversarialQuorum` |
| CAP-056 | Three-pass sweep: architecture, then module contracts, then line-level CWE rules in exposure order | `hierarchical_sweep` |
| CAP-061 | Counterfactual mutation sweeping (inject a known bug, check the sweep finds it) | `mutation_sensitivity` |
| CAP-064 | Memory-bandwidth roofline pacer for background cycling | `measure_copy_bandwidth`, `RooflinePacer` |
| CAP-067 | Contrastive vulnerable / safe line pairs with an explanation of the difference | `contrastive_pairs` |
| CAP-073 | Cross-language FFI boundaries (Rust, C, Python ctypes, Node) audited as one unit | `ffi_choreography` |
| CAP-079 | HTTP Range paging of 4 KB cells (HTTPS, S3 presigned URLs, IPFS gateways), Merkle-verified, batch size follows throughput | `RangePager`, `RemoteObject` |
| Grid A columns 1, 2, 10, 13 | O_DIRECT preadv2 scatter-gather reads, userfaultfd cold paging, thermal / battery slice throttling, selective AES-256-XTS, for every implemented topic | `fourth_mode_hw::grid_*` |
| Grid A topics 4, 6 | Shared-trunk zero-duplication arena; per-tile SHA-256 & BLAKE3 Merkle verification | `SharedTrunkArena`, `GridTopic::{SharedTrunk, MerkleVerify}` |
| Grid B CAP-933..937 | Cross-slice epistemic uncertainty and divergence scoring on the five Domain II sweep topics | shared `uncertainty.rs` ([divergence-scoring.md](divergence-scoring.md)) |

## 2. How it works

```mermaid
flowchart LR
  F[(weight file)] -->|O_DIRECT / io_uring| A[ring arena slot B]
  A -->|finish_load| C[compute on slot A]
  F -->|first touch| U[userfaultfd handler] --> V{Merkle verify\nSHA-256 + BLAKE3}
  V -->|ok| P[page installed]
  V -->|fail| Z[zero page + failure count]
  S[sysfs thermal / battery] --> G[duty-cycle governor] -->|sleep, width| C
  T[hot trunk] -->|shm publish once| X[CLI / desktop / sentinel attach read-only]
```

- **`crates/nexus-fm-sys`** is a small crate with only `libc`, `io-uring` and `windows-sys` so its Windows half
  can be type-checked with `cargo check -p nexus-fm-sys --target x86_64-pc-windows-msvc` from Linux.
  - `AlignedBuf`: zeroed 4096-aligned buffers.
  - `direct`: `open_direct` and `read_cells_vectored`. Offsets are merged into contiguous runs, one
    `preadv2(RWF_NOWAIT)` per run, then a blocking retry if the data was not ready.
  - `arena`: the slot state machine. A loading slot cannot be read or reloaded, and `Drop` drains the kernel
    ring before freeing buffers.
  - `fault`: `ColdRegion` (Linux userfaultfd, user-mode-only, needs no privilege) and `PlaceholderRegion`
    (Windows VirtualAlloc2 placeholders, materialized explicitly).
  - `shm`: `SharedRegion` publish / attach.
  - `sensors`: Linux sysfs, Windows `GetSystemPowerStatus`, and `/proc/self/io`.
  - `numa`: node topology and `sched_setaffinity`.
- **Merkle tree** leaves are `H(0x00 || page)` and nodes `H(0x01 || left || right)` (RFC 6962 style domain
  separation). Both hash families must match the signed roots.
- **`.nxwarm`** layout: page 0 holds the magic `NXWARM01`, a length and the JSON header (section table and
  signed roots). Sections follow on page boundaries. Opening maps the file and checks the signature. The
  payload is hashed only when a section is first used.
- **Duty-cycle governor**: proportional response inside a 6 C band below the limit. At or above the limit the
  slice width halves. On battery the duty is at most 0.7, and the width scales with budget / discharge. Widths
  round down to the 0.25B grid.
- **Range pager**: one `Range: bytes=a-b` request per batch of contiguous cells. Every cell is verified before
  it is returned. The batch doubles while throughput rises and halves when it falls or a cell fails.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Tampered or corrupted weights on disk, in an image or from a remote server | Dual-hash Merkle verification before use; signed roots with a caller-pinned Ed25519 key; fail closed | NIST SI-7, SC-13; CWE-345, CWE-347 |
| Second-preimage tricks on the tree | Leaf / node domain separation; page count bound into the signed message | CWE-345 |
| Kernel writes into freed memory | Arena slots are owned by the ring until reaped; `Drop` drains outstanding I/O | CWE-416 |
| Out-of-bounds kernel reads / writes | Offsets checked (cell aligned, inside the file, capped count) before any submission | CWE-119, CWE-787 |
| Other users reading or writing shared weights | POSIX objects `O_EXCL`, mode 0600 then 0400; attach maps are read-only (tested); Windows `Local\` namespace | NIST AC-3, AC-6; CWE-276, CWE-732 |
| Shared memory swapped under an attacher | Attachers verify SHA-256 of the region before use | CWE-345 |
| Remote fetches used for SSRF | https only; literal private, link-local and metadata IPs refused; no redirects; URL credentials refused; plain http only to loopback with an explicit opt-in (**INSECURE - DEV ONLY**, for local tests) | OWASP API7, CWE-918 |
| Oversized inputs | Caps: 1 GiB buffers, 64 cells per vectored read, 4096 cells per slot, 64 GiB cold regions, 16 GiB shared regions, 4 KB per sensor file, 5,000 mutants | CWE-400 |
| Weak or repeated XTS keys | 512-bit key from the OS CSPRNG; key halves must differ (IEEE 1619 / SP 800-38E); sector tweak binds ciphertext to its position. XTS gives confidentiality only; integrity comes from the Merkle tree over ciphertext | NIST SC-28, SC-13; CWE-321, CWE-1240 |
| Sensor spoofing to stop work | Out-of-range readings are discarded; the governor only ever slows work down, never speeds it up past the request | CWE-20 |
| Audit tools fooled by fabricated evidence | The quorum verifier re-reads the cited lines from the source; rebuttals must be verbatim, earlier, in the same function and an early-exit guard | NIST AU-10 |

This work follows the standards above, but that does not make it certified: formal compliance needs an
assessment.

## 4. How to use it

```rust
use nexus_runtime::fourth_mode_hw::*;
// Sign roots once when the model is packed.
let tree = MerkleTree4k::build(&weights)?;
let seg7 = SignedMerkleRoots::sign(&tree, &pkcs8)?.to_seg7()?;
// At load: verify the record against the pinned key, then read pages through the pager.
let roots = SignedMerkleRoots::from_seg7(&seg7)?.verify(&pinned_key_hex)?;
let mut pager = VerifiedPager::open(path, tree, roots)?;
let page = pager.page(42)?;

// Double-buffered streaming of a slice schedule (io_uring on Linux).
double_buffered_pass(path, 4096, 34_000, &schedule, nexus_fm_sys::arena::Backend::IoUring, |k, bytes| run_slice(k, bytes))?;

// Governor per slice.
let d = DutyCycleGovernor::default().decide(&nexus_fm_sys::sensors::read_system(), 8.0, slice_ms);
```

Remote cells: `RemoteObject::parse("ipfs://<cid>", "https://gateway.example")`, then `RangePager::new(...)` and
`fetch_cells(&ids).await`. S3 objects are read through a presigned GET URL (`s3+presigned:https://...`), so no
cloud credentials enter NEXUS.

## 5. Dependencies

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| io-uring | 0.7.17 (already in Cargo.lock) | Linux submission rings | OSV query 2026-12-08: none |
| libc | 0.2.191 (already pinned) | syscalls | already tracked |
| windows-sys | 0.61.2 (already pinned) | IoRing, FileMapping, VirtualAlloc2, power status | already tracked |
| blake3 | 1.8.9 (already pinned, `pure`) | BLAKE3 leaves | already tracked |
| aes | 0.8.4 (already in Cargo.lock) | AES-256 block cipher, AES-NI at runtime | OSV query 2026-12-08: none |
| xts-mode | 0.5.1 (new, MIT, RustCrypto cipher traits) | XTS mode | OSV query 2026-12-08: none |

## 6. Limitations and known risks

- Unit scale: tiles are 16 x 16, files are a few MiB (140 MiB for `.nxwarm`). Real 600B timings are PC-pass
  items.
- Windows IoRing, FileMapping and VirtualAlloc2 code is type-checked here and **runs only on the PC pass**
  (FM-PC-30). Windows has no user-mode page-fault delivery, so placeholders are materialized by the router
  before compute.
- `ColdRegion` faults are user-mode only: a kernel syscall reading into an untouched page gets `EFAULT`.
  Callers read into their own buffers.
- The cloud container has no thermal zones or battery. The governor is tested against the kernel's sysfs file
  formats in a fixture tree. Real sensors are FM-PC-31.
- Still open, needing a GPU, TPM or the PC (GPU work needs the owner's yes, see `docs/security/gpu-safety-rules.md`):
  - CAP-021: NUMA plus hybrid CPU / iGPU / dGPU / NPU placement.
  - CAP-022 and the grid column 6 rows: the PCIe congestion valve.
  - Grid topic 9: the VRAM / DRAM / NVMe waterfall cache.
  - Grid topic 11: WebGPU storage-buffer paging.
  - Grid B CAP-909..916: the hardware-key half of tenant isolation.
- Grid B UI telemetry (CAP-901..908) and power (CAP-925..932) rows wait for the shared telemetry and
  power-budget modules, so each quality has one implementation.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `backend()` reports `Thread` on Linux | io_uring refused (old kernel, seccomp, `io_uring_disabled=2`). The fallback is correct but slower |
| `open_direct` returns `false` | The filesystem has no O_DIRECT (tmpfs). Reads are buffered and say so |
| `userfaultfd` fails with EPERM | Kernel < 5.11, or seccomp blocks it. Cold paging is unavailable; use the arena |
| `shm_open(create)` EEXIST | A stale region from a crashed publisher. Remove `/dev/shm/nexus-<name>` after checking no process uses it |
| `RangePager` "server did not honour Range" | The server returned 200. Use an object store or gateway that supports byte ranges |

## 8. Test evidence

- `crates/nexus-fm-sys` unit tests (8).
- `crates/nexus-runtime/tests/fourth_mode_domain_i_ii_finish.rs` (16 tests).
- Grid tests in `crates/nexus-runtime/tests/fourth_mode_swarm_sweep_caps.rs`.
- The evidence run is linked from [FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md](../track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md)
  and [fourth-mode-verification.md](fourth-mode-verification.md).
