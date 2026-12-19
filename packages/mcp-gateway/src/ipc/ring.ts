// =============================================================================
// File: packages/mcp-gateway/src/ipc/ring.ts
// @security NIST SP 800-53 AC-3 / SC-4 / SI-7 / SI-10, CWE-20 / CWE-276 / CWE-345 / CWE-400 / CWE-787
// Purpose: CAP-435 client side for the Node mcp-gateway: speaks the same shared ring file format as
//          `crates/nexus-fm-sys/src/ipc_ring.rs` (header 64 B, slots of seq u64 | len u32 | crc32 u32 |
//          payload) so the gateway can call nexus-runtime without an HTTP hop. Node has no mmap, so it
//          uses pread/pwrite on the same file: on Linux the page cache IS the shared memory, so every
//          write is visible to the Rust peer's mapping at once.
// Ordering: the producer pwrites len/crc/payload first and the 8-byte commit sequence LAST (separate
//          syscalls, so the kernel has finished the first copy); the consumer reads the sequence first.
//          A per-slot CRC-32 (the same IEEE polynomial as zlib.crc32) catches any torn or forged slot.
// Security: the directory must be a real directory owned by this uid with mode 0700; ring files are
//          created with flag "wx" (O_EXCL) and mode 0600 (CWE-276); sizes and counts are bounded before use
//          (CWE-20/400); a slot with a wrong length or CRC is dropped and counted, never returned (CWE-345);
//          the producer never overwrites a slot the consumer has not released (CWE-787).
// Dependencies: node:fs, node:zlib (crc32 needs Node >= 22.2), no packages.
// Limits: POSIX only (the Rust side is POSIX only); messages larger than a slot are refused (use HTTP).
// =============================================================================

import * as fs from "node:fs";
import { crc32 } from "node:zlib";
import * as path from "node:path";

export const HEADER = 64;
export const SLOT_HEADER = 16;
export const DEFAULT_SLOTS = 64;
export const DEFAULT_SLOT = 64 * 1024;
const MAX_SLOTS = 4096;
const MAX_SLOT = 1 << 20;
const MAGIC = Buffer.from("NXRING01", "ascii");

/** SECURITY: client ids are allow-listed so they cannot escape the ring directory (CWE-22). */
export function validClientId(id: string): boolean {
  return /^[a-z0-9-]{1,48}$/.test(id);
}

/** The directory must be a real directory, ours, mode 0700. */
export function checkRingDir(dir: string): void {
  const st = fs.lstatSync(dir);
  if (!st.isDirectory()) {
    throw new Error("ring directory must be a real directory owned by this user with mode 0700");
  }
  if (typeof process.getuid === "function" && (st.uid !== process.getuid() || (st.mode & 0o077) !== 0)) {
    throw new Error("ring directory must be a real directory owned by this user with mode 0700");
  }
}

function sleepMs(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** One end of a ring file (producer or consumer). */
export class RingEnd {
  readonly fd: number;
  readonly slots: number;
  readonly slotSize: number;
  readonly producer: boolean;
  pos = 0n;
  dropped = 0;
  private readonly u64 = Buffer.alloc(8);

  constructor(fd: number, slots: number, slotSize: number, producer: boolean) {
    this.fd = fd;
    this.slots = slots;
    this.slotSize = slotSize;
    this.producer = producer;
  }

  static create(file: string, producer: boolean, slots = DEFAULT_SLOTS, slotSize = DEFAULT_SLOT): RingEnd {
    if (slots < 2 || slots > MAX_SLOTS || slotSize < 64 || slotSize > MAX_SLOT || slotSize % 8 !== 0) {
      throw new Error("ring: slots 2..=4096, slot size 64..=1 MiB and a multiple of 8");
    }
    checkRingDir(path.dirname(file));
    // "wx" = O_CREAT | O_EXCL, and O_NOFOLLOW semantics follow from O_EXCL on an existing name.
    const fd = fs.openSync(file, "wx+", 0o600);
    fs.ftruncateSync(fd, HEADER + slots * slotSize);
    const h = Buffer.alloc(16);
    MAGIC.copy(h, 0);
    h.writeUInt32LE(slots, 8);
    h.writeUInt32LE(slotSize, 12);
    fs.writeSync(fd, h, 0, 16, 0);
    return new RingEnd(fd, slots, slotSize, producer);
  }

  static open(file: string, producer: boolean): RingEnd {
    const st = fs.lstatSync(file);
    if (!st.isFile()) {
      throw new Error("ring file must be a regular file owned by this user with mode 0600");
    }
    if (typeof process.getuid === "function" && (st.uid !== process.getuid() || (st.mode & 0o077) !== 0)) {
      throw new Error("ring file must be a regular file owned by this user with mode 0600");
    }
    const fd = fs.openSync(file, "r+");
    const h = Buffer.alloc(16);
    fs.readSync(fd, h, 0, 16, 0);
    const slots = h.readUInt32LE(8);
    const slotSize = h.readUInt32LE(12);
    if (!h.subarray(0, 8).equals(MAGIC) || slots < 2 || slots > MAX_SLOTS || slotSize < 64 || slotSize > MAX_SLOT || slotSize % 8 !== 0 || st.size !== HEADER + slots * slotSize) {
      fs.closeSync(fd);
      throw new Error("ring header or size is not valid");
    }
    return new RingEnd(fd, slots, slotSize, producer);
  }

  get maxPayload(): number {
    return this.slotSize - SLOT_HEADER;
  }
  private slotOffset(pos: bigint): number {
    return HEADER + Number(pos % BigInt(this.slots)) * this.slotSize;
  }
  private readU64(off: number): bigint {
    fs.readSync(this.fd, this.u64, 0, 8, off);
    return this.u64.readBigUInt64LE(0);
  }
  private writeU64(off: number, v: bigint): void {
    this.u64.writeBigUInt64LE(v, 0);
    fs.writeSync(this.fd, this.u64, 0, 8, off);
  }

  /** Producer: queue one message; false when every slot is still unconsumed. */
  push(payload: Uint8Array): boolean {
    if (!this.producer) throw new Error("push on a consumer ring");
    if (payload.length > this.maxPayload) throw new Error("message larger than a ring slot");
    // SECURITY: never overwrite an unconsumed slot (CWE-787).
    if (this.pos - this.readU64(24) >= BigInt(this.slots)) return false;
    const off = this.slotOffset(this.pos);
    const body = Buffer.alloc(8 + payload.length);
    body.writeUInt32LE(payload.length, 0);
    body.writeUInt32LE(crc32(payload) >>> 0, 4);
    Buffer.from(payload.buffer, payload.byteOffset, payload.length).copy(body, 8);
    fs.writeSync(this.fd, body, 0, body.length, off + 8); // len, crc, payload first ...
    this.writeU64(off, this.pos + 1n); // ... commit sequence last
    this.pos += 1n;
    this.writeU64(16, this.pos);
    return true;
  }

  /** Consumer: next committed message or null. Torn/forged slots are dropped and counted. */
  pop(): Buffer | null {
    if (this.producer) throw new Error("pop on a producer ring");
    for (;;) {
      const off = this.slotOffset(this.pos);
      if (this.readU64(off) !== this.pos + 1n) return null;
      const hdr = Buffer.alloc(8);
      fs.readSync(this.fd, hdr, 0, 8, off + 8);
      const len = hdr.readUInt32LE(0);
      const crc = hdr.readUInt32LE(4);
      let out: Buffer | null = null;
      if (len <= this.maxPayload) {
        const p = Buffer.alloc(len);
        fs.readSync(this.fd, p, 0, len, off + SLOT_HEADER);
        if ((crc32(p) >>> 0) === crc) out = p;
      }
      this.pos += 1n;
      this.writeU64(24, this.pos); // release the slot only after the copy
      if (out) return out;
      this.dropped += 1;
    }
  }

  /** Blocking pop with a deadline (ms); sleeps in short steps after a hot window. */
  popWait(timeoutMs: number): Buffer | null {
    const t0 = Date.now();
    let spins = 0;
    for (;;) {
      const m = this.pop();
      if (m) return m;
      if (Date.now() - t0 >= timeoutMs) return null;
      if (++spins > 200) sleepMs(spins > 2000 ? 1 : 0.05);
    }
  }
  pushWait(payload: Uint8Array, timeoutMs: number): boolean {
    const t0 = Date.now();
    let spins = 0;
    for (;;) {
      if (this.push(payload)) return true;
      if (Date.now() - t0 >= timeoutMs) return false;
      if (++spins > 200) sleepMs(0.05);
    }
  }
  close(): void {
    try {
      fs.closeSync(this.fd);
    } catch {
      /* already closed */
    }
  }
}

/** A client: creates its own request/response ring pair in the server's directory. */
export class RingClient {
  private readonly req: RingEnd;
  private readonly resp: RingEnd;
  private readonly files: string[];

  private constructor(req: RingEnd, resp: RingEnd, files: string[]) {
    this.req = req;
    this.resp = resp;
    this.files = files;
  }

  static connect(dir: string, id: string): RingClient {
    if (!validClientId(id)) throw new Error("client id must be 1..=48 chars of [a-z0-9-]");
    checkRingDir(dir);
    const rp = path.join(dir, `${id}.resp`);
    const qp = path.join(dir, `${id}.req`);
    // Response ring first, request ring last: the server attaches when it sees the request file.
    const resp = RingEnd.create(rp, false);
    const req = RingEnd.create(qp, true);
    return new RingClient(req, resp, [rp, qp]);
  }

  /** One request, one answer; null on timeout (server absent or slow: the caller falls back to HTTP). */
  call(message: Uint8Array, timeoutMs = 5000): Buffer | null {
    if (!this.req.pushWait(message, timeoutMs)) return null;
    return this.resp.popWait(timeoutMs);
  }

  /** JSON convenience for the runtime listener's request shape. */
  callJson(method: string, urlPath: string, opts: { headers?: Record<string, string>; body?: string; timeoutMs?: number } = {}): { status: number; headers: Record<string, string>; body: string } | null {
    const msg = Buffer.from(JSON.stringify({ method, path: urlPath, headers: opts.headers ?? {}, body: opts.body ?? "" }), "utf8");
    const out = this.call(msg, opts.timeoutMs ?? 5000);
    if (!out) return null;
    const j = JSON.parse(out.toString("utf8"));
    if (typeof j.status !== "number" || typeof j.body !== "string") throw new Error("ring reply is not a runtime response");
    return { status: j.status, headers: j.headers ?? {}, body: j.body };
  }

  close(): void {
    this.req.close();
    this.resp.close();
    for (const f of this.files) {
      try {
        fs.unlinkSync(f);
      } catch {
        /* already gone */
      }
    }
  }
}
