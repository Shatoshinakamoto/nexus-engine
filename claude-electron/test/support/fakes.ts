/**
 * File: claude-electron/test/support/fakes.ts
 * Purpose: Test doubles shared by the Electron main-process unit tests: temporary data folders, a fake OS cipher,
 *          a scripted confirmation dialog, a fake child-process spawner with a manual clock, and a tiny loopback
 *          HTTP server for the HTTP, chat and bridge tests.
 * Security: test-only code. The fake cipher is NOT encryption (it only reverses bytes, so tests can see that the
 *           stores never write the plain value); it must never be used outside tests. The HTTP server binds
 *           127.0.0.1 on a random port and is closed after each test.
 * Dependencies: node:fs, node:os, node:path, node:http.
 */

import http from "node:http";
import { mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import type { DialogPort } from "../../src/main/approvals.ts";
import type { OsCipher } from "../../src/main/keychain.ts";
import type { ChildHandle, Spawner } from "../../src/main/spawn.ts";
import type { Clock } from "../../src/main/supervisor.ts";
import type { LaunchPlan } from "../../../claude-ui/src/shared/launch.ts";

/**
 * A fresh private temporary folder, removed by `cleanup`. The path is the folder's real path (on macOS the system
 * temporary folder is reached through the /var link), because the engine state checks refuse links on the way.
 */
export function tempDir(prefix = "nexus-electron-test-"): { dir: string; cleanup: () => void } {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Test-only stand-in for safeStorage: byte reversal plus a marker, never real encryption. */
export function fakeCipher(available = true): OsCipher & { setAvailable(v: boolean): void } {
  let ok = available;
  return {
    setAvailable: (v: boolean) => void (ok = v),
    status: () => (ok ? { ok: true, backend: "test" } : { ok: false, reason: "the test keyring is locked." }),
    encrypt: (plain: string) => Buffer.concat([Buffer.from("FAKE:"), Buffer.from(plain, "utf8").reverse()]),
    decrypt: (data: Buffer) => {
      if (!data.subarray(0, 5).equals(Buffer.from("FAKE:"))) throw new Error("not ours");
      return Buffer.from(data.subarray(5)).reverse().toString("utf8");
    },
  };
}

/** A dialog that answers from a script and records every question. */
export function scriptedDialog(answers: (boolean | "hang" | "throw")[] = []): DialogPort & { asked: { message: string; detail: string; allowLabel: string }[]; open: number; maxOpen: number } {
  const d = {
    asked: [] as { message: string; detail: string; allowLabel: string }[],
    open: 0,
    maxOpen: 0,
    async confirm(q: { title: string; message: string; detail: string; allowLabel: string; signal: AbortSignal }): Promise<boolean> {
      d.asked.push({ message: q.message, detail: q.detail, allowLabel: q.allowLabel });
      d.open++;
      d.maxOpen = Math.max(d.maxOpen, d.open);
      const a = answers.length ? answers.shift()! : false;
      try {
        if (a === "throw") throw new Error("dialog failed");
        if (a === "hang") {
          await new Promise<void>((resolve) => q.signal.addEventListener("abort", () => resolve(), { once: true }));
          return false;
        }
        await new Promise((r) => setImmediate(r));
        return a;
      } finally {
        d.open--;
      }
    },
  };
  return d;
}

/** A clock whose timers run only when the test advances time. */
export class ManualClock implements Clock {
  private t = 1_800_000_000_000;
  private timers = new Map<number, { at: number; fn: () => void }>();
  private seq = 1;
  now(): number {
    return this.t;
  }
  setTimeout(fn: () => void, ms: number): unknown {
    const id = this.seq++;
    this.timers.set(id, { at: this.t + ms, fn });
    return id;
  }
  clearTimeout(handle: unknown): void {
    this.timers.delete(handle as number);
  }
  /** Moves time forward, running due timers in order (and timers they schedule). */
  async advance(ms: number): Promise<void> {
    const end = this.t + ms;
    for (;;) {
      const due = [...this.timers.entries()].filter(([, v]) => v.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      this.timers.delete(due[0]);
      this.t = Math.max(this.t, due[1].at);
      due[1].fn();
      await flush();
    }
    this.t = end;
    await flush();
  }
}

/** Lets pending promise callbacks run. */
export async function flush(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

export interface FakeChild extends ChildHandle {
  plan: LaunchPlan;
  program: string;
  signals: string[];
  exit(code: number | null, signal?: string | null): void;
  line(stream: "stdout" | "stderr", text: string): void;
}

/** Spawner that records launches; children exit only when told to (or on SIGKILL when `dieOnKill`). */
export function fakeSpawner(opts: { dieOnTerm?: boolean; throwOnSpawn?: boolean } = {}): Spawner & { children: FakeChild[] } {
  let pid = 4000;
  const s = {
    children: [] as FakeChild[],
    spawn(plan: LaunchPlan, program: string): ChildHandle {
      if (opts.throwOnSpawn) throw new Error("spawn failed");
      const exitCbs: ((c: number | null, s: string | null) => void)[] = [];
      const lineCbs: ((s: "stdout" | "stderr", l: string) => void)[] = [];
      let exited = false;
      const child: FakeChild = {
        pid: ++pid,
        plan,
        program,
        signals: [],
        onExit: (cb) => void exitCbs.push(cb),
        onLine: (cb) => void lineCbs.push(cb),
        kill(signal) {
          child.signals.push(signal);
          if (signal === "SIGKILL" || opts.dieOnTerm !== false) child.exit(null, signal);
        },
        exit(code, signal = null) {
          if (exited) return;
          exited = true;
          exitCbs.forEach((cb) => cb(code, signal));
        },
        line(stream, text) {
          lineCbs.forEach((cb) => cb(stream, text));
        },
      };
      s.children.push(child);
      return child;
    },
  };
  return s;
}

/** A loopback HTTP server for one test; `handler` decides each answer. */
export async function loopbackServer(handler: http.RequestListener): Promise<{ port: number; close: () => Promise<void>; requests: { method: string; url: string; body: string }[] }> {
  const requests: { method: string; url: string; body: string }[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      requests.push({ method: req.method ?? "", url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
      handler(req, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    port,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
