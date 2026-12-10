# Memory-mapped ring IPC: proxy, runtime and mcp-gateway (CAP-435)

## 1. Overview
Local HTTP/JSON between the NEXUS services costs a TCP hop, a header parse and extra allocations per call. CAP-435
adds an opt-in shared-memory path: lock-free single-producer/single-consumer rings in files under a private
directory. POSIX only (Windows keeps HTTP; PC check).

## 2. How it works
```mermaid
flowchart LR
  P[nexus-proxy<br/>RingClient proxy-PID] -- "id.req / id.resp" --> D[(NEXUS_IPC_RING_DIR 0700)]
  G[mcp-gateway Node<br/>pread/pwrite client] --> D
  R[nexus-runtime<br/>RingServer + same axum Router] --> D
```
* `crates/nexus-fm-sys/src/ipc_ring.rs`: `Ring` (mmap, header 64 B, slots `seq u64 | len u32 | crc32 u32 | payload`),
  `RingClient`, `RingServer` (one thread per client, discovery by scanning for `*.req`).
* `crates/nexus-runtime/src/ipc_ring_server.rs`: turns a frame `{"method","path","headers","body"}` into a request on
  the SAME router the HTTP listener serves, answer `{"status","headers","body"}`. Started when
  `NEXUS_IPC_RING_DIR=<dir>` is set (off by default).
* `crates/nexus-proxy/src/upstream.rs`: with `NEXUS_RUNTIME_RING_DIR=<dir>` the runtime model catalog (`/api/tags`)
  is fetched over the ring; any failure falls back to HTTP.
* `packages/mcp-gateway/src/ipc/ring.ts`: Node client (no mmap in Node: pread/pwrite on the same file, the page cache
  is the shared memory); commit sequence is written last, CRC-32 (zlib) guards every slot.

## 3. How it is secure
Directory must be owned by the caller with mode 0700, ring files O_EXCL|O_NOFOLLOW mode 0600 (CWE-276, CWE-59);
header and size validated before mapping (CWE-20/400); a torn or forged slot (CRC/length) is dropped and counted,
never returned (CWE-345, NIST SP 800-53 SI-7); the producer never overwrites an unconsumed slot (CWE-787); client ids `[a-z0-9-]` (CWE-22).
Over the ring the runtime's middleware still applies (management token required; tested: 401 without, 200 with
the forwarded `Authorization` header); only GET and POST, origin-form paths (no absolute URL, no `//host`), allow-listed
headers, 10 s call cap so a streaming route answers 504 (CWE-918, CWE-113, CWE-400).

## 4. How to use it
`NEXUS_IPC_RING_DIR=/run/user/1000/nexus-rings nexus-runtime serve ...`, and on the proxy
`NEXUS_RUNTIME_RING_DIR=/run/user/1000/nexus-rings`. Node: `RingClient.connect(dir, "gateway").callJson("GET", "/api/tags")`.

## 5. Dependencies
No new third-party crates: `nexus-fm-sys` (libc already pinned), `tower` 0.5.3 (already in the lock via axum) with its
`util` feature, workspace crates. Node uses only built-ins (`zlib.crc32` needs Node >= 22.2).

## 6. Limitations
* Only non-streaming JSON routes use the ring; replies over about 48 KiB become a 502 line (caller falls back to HTTP);
  chat streaming stays HTTP. The proxy uses the ring for the catalog only so far.
* Measured (cloud container, 4 cores): Rust echo round trip p50 about 1-2 us, p99 about 50-65 us (`ipc_ring` test);
  Node client to the real runtime `/api/tags` p50 about 465 us, p99 about 1.8 ms (includes the route's own work and
  Node's syscalls). So "sub-50 us" holds for the Rust transport, not for Node; Node is not zero-copy.
* Windows is not implemented (named pipes would be the transport): PC check. SPSC per file, so each client has its own pair.

## 7. Troubleshooting
`ring directory must be ... mode 0700`: `chmod 700 <dir>`. A client that crashes leaves `id.req/id.resp`; delete them.
`call` returning null/None = server absent or slow: use HTTP.

## 8. Test evidence
`crates/nexus-fm-sys/tests/ipc_ring.rs` (8 tests incl. two-process), `crates/nexus-proxy/tests/fourth_mode_ring_ipc.rs`
(CAP-435: runtime router served over rings to a Rust client, the proxy catalog fetch and a Node process),
`packages/mcp-gateway/tests/ring.test.ts` (Node, 4 tests; run with `npx tsx --test`). Run folder: see the checklist.
