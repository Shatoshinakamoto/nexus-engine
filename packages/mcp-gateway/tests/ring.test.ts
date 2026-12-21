// CAP-435 Node side: the ring client's own behaviour (the cross-process proof against the Rust runtime is
// crates/nexus-proxy/tests/fourth_mode_ring_ipc.rs). Temp dirs are 0700 per test.
// Security: test-only code, never shipped in a package (NIST SP 800-218 PW.8 developer testing).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { crc32 } from "node:zlib";
import { RingClient, RingEnd, HEADER, SLOT_HEADER, checkRingDir, validClientId } from "../src/ipc/ring.js";

function scratch(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "nexus-ring-node-"));
  fs.chmodSync(d, 0o700);
  return d;
}

test("crc32 is the IEEE check value (same as the Rust side)", () => {
  assert.equal(crc32(Buffer.from("123456789")) >>> 0, 0xcbf43926);
});

test("ordered delivery across wraparound, full ring refuses instead of overwriting", () => {
  const d = scratch();
  const f = path.join(d, "r.ring");
  const prod = RingEnd.create(f, true, 4, 64);
  const cons = RingEnd.open(f, false);
  for (let i = 0; i < 4; i++) assert.equal(prod.push(Buffer.from([i])), true);
  assert.equal(prod.push(Buffer.from([9])), false, "fifth message waits");
  assert.deepEqual([...cons.pop()!], [0]);
  assert.equal(prod.push(Buffer.from([9])), true, "freed slot is reusable");
  for (const want of [1, 2, 3, 9]) assert.deepEqual([...cons.pop()!], [want]);
  assert.equal(cons.pop(), null);
  for (let i = 0; i < 100; i++) {
    assert.equal(prod.push(Buffer.from(`m${i}`)), true);
    assert.equal(cons.pop()!.toString(), `m${i}`);
  }
  assert.throws(() => prod.push(Buffer.alloc(64)), /larger than a ring slot/);
  prod.close();
  cons.close();
  fs.rmSync(d, { recursive: true });
});

test("a torn slot is dropped, never returned", () => {
  const d = scratch();
  const f = path.join(d, "r.ring");
  const prod = RingEnd.create(f, true, 4, 64);
  const cons = RingEnd.open(f, false);
  prod.push(Buffer.from("good-one"));
  prod.push(Buffer.from("will-be-flipped"));
  prod.push(Buffer.from("good-two"));
  const fd = fs.openSync(f, "r+");
  fs.writeSync(fd, Buffer.from("X"), 0, 1, HEADER + 64 + SLOT_HEADER);
  fs.closeSync(fd);
  assert.equal(cons.pop()!.toString(), "good-one");
  assert.equal(cons.pop()!.toString(), "good-two");
  assert.equal(cons.dropped, 1);
  fs.rmSync(d, { recursive: true });
});

test("hostile directories, ids and files are refused", () => {
  const d = scratch();
  const open = path.join(d, "open");
  fs.mkdirSync(open, { mode: 0o755 });
  fs.chmodSync(open, 0o755);
  if (process.platform !== "win32") {
    assert.throws(() => checkRingDir(open), /mode 0700/);
  }
  assert.throws(() => RingClient.connect(d, "../evil"), /client id/);
  assert.equal(validClientId("ok-1"), true);
  assert.equal(validClientId("Bad"), false);
  const junk = path.join(d, "junk.ring");
  fs.writeFileSync(junk, Buffer.alloc(4096, 7), { mode: 0o600 });
  assert.throws(() => RingEnd.open(junk, false), /not valid/);
  const wide = path.join(d, "wide.ring");
  RingEnd.create(wide, true, 4, 64).close();
  fs.chmodSync(wide, 0o644);
  if (process.platform !== "win32") {
    assert.throws(() => RingEnd.open(wide, false), /mode 0600/);
  }
  assert.throws(() => RingEnd.create(path.join(d, "x.ring"), true, 1, 64), /slots/);
  fs.rmSync(d, { recursive: true });
});
