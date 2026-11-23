/**
 * File: claude-electron/src/main/service-logs.ts
 * Purpose: Per-service log handling for the supervisor: splits child output into lines, cleans and redacts each
 *          line, keeps the last 4,000 lines per service in memory (ring buffer) for the Activity view, writes them
 *          to `<data>/logs/<service>.log` with size rotation, and limits how many live log events reach the
 *          renderer per second.
 * Inputs: raw stdout/stderr bytes from supervised services (local programs, but their output can contain
 *         anything: tokens, paths, terminal escapes).
 * Outputs: LogEntry objects and log files.
 * Security:
 *  - Every line is redacted before it is kept, written or shown (claude-ui shared/redact.ts: tokens, keys,
 *    passwords, emails, home folder names, private addresses; CWE-532, NIST AU-9).
 *  - Terminal escape sequences and control characters are removed, so a service cannot spoof log lines or
 *    inject terminal commands into a copied log (CWE-117, CWE-150).
 *  - Lines are capped at 2,000 characters, the buffer at 4,000 lines, files at 5 MB × 4 and 7 days, live events at
 *    200 per second per service (CWE-400, CWE-779 logging of excessive data).
 *  - Log files are created with mode 0600 inside the owner-only data folder (CWE-276).
 * Dependencies: node:fs, node:path, claude-ui shared/redact.ts, ./limits.
 */

import { createWriteStream, promises as fsp, statSync, type WriteStream } from "node:fs";
import { join } from "node:path";
import type { LogEntry, ServiceId } from "../../../claude-ui/src/bridge/types.ts";
import { redact } from "../../../claude-ui/src/shared/redact.ts";
import { LOG_FILE_KEEP, LOG_FILE_MAX_AGE_MS, LOG_FILE_ROTATE_BYTES, MAX_LOG_EVENTS_PER_SECOND, MAX_LOG_LINES, MAX_LOG_LINE_CHARS } from "./limits.ts";

// ANSI/VT escape sequences (CSI, OSC and two-character escapes). Linear: no nested quantifiers (CWE-1333).
const ANSI = /\u001b\[[0-?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]{0,512}(?:\u0007|\u001b\\)|\u001b[@-Z\\-_]/g;

/** Cleans one line of service output for display and storage. */
export function cleanLogLine(raw: string): string {
  const text = raw.replace(ANSI, "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "").replace(/\t/g, "  ").trimEnd();
  const capped = text.length > MAX_LOG_LINE_CHARS ? `${text.slice(0, MAX_LOG_LINE_CHARS - 1)}…` : text;
  return redact(capped);
}

/** Splits a byte stream into lines without buffering an endless line (flushes at 16 KiB). */
export class LineSplitter {
  private buffer = "";
  constructor(private readonly onLine: (line: string) => void, private readonly maxPending = 16 * 1024) {}

  push(chunk: Buffer | string): void {
    this.buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    let i = this.buffer.indexOf("\n");
    while (i !== -1) {
      this.onLine(this.buffer.slice(0, i).replace(/\r$/, ""));
      this.buffer = this.buffer.slice(i + 1);
      i = this.buffer.indexOf("\n");
    }
    // SECURITY: a child that never prints a newline cannot grow memory without bound (CWE-400).
    if (this.buffer.length > this.maxPending) {
      this.onLine(this.buffer);
      this.buffer = "";
    }
  }

  end(): void {
    if (this.buffer.length) this.onLine(this.buffer);
    this.buffer = "";
  }
}

/** Fixed-size ring buffer of log entries for one service. */
export class LogRing {
  private items: LogEntry[] = [];
  constructor(private readonly capacity = MAX_LOG_LINES) {}

  push(entry: LogEntry): void {
    this.items.push(entry);
    if (this.items.length > this.capacity) this.items.splice(0, this.items.length - this.capacity);
  }

  /** The newest `limit` entries, oldest first; none when `limit` is 0, negative or not a number. */
  tail(limit: number): LogEntry[] {
    // `slice(-0)` would return every entry, so a zero or invalid limit is answered explicitly.
    return limit > 0 ? this.items.slice(-limit) : [];
  }
}

/** Allows at most `perSecond` events per second; returns false when an event should be dropped. */
export class RateGate {
  private windowStart = 0;
  private count = 0;
  constructor(private readonly perSecond = MAX_LOG_EVENTS_PER_SECOND, private readonly now: () => number = Date.now) {}

  allow(): boolean {
    const t = this.now();
    if (t - this.windowStart >= 1000) {
      this.windowStart = t;
      this.count = 0;
    }
    return ++this.count <= this.perSecond;
  }
}

/** Appends cleaned lines to `<dir>/<service>.log`, rotating by size. */
export class LogFiles {
  private streams = new Map<ServiceId, { stream: WriteStream; size: number }>();
  /** Lines written while a file is being rotated (bounded), flushed into the new file afterwards. */
  private rotating = new Map<ServiceId, string[]>();
  constructor(private readonly dir: string) {}

  /** Deletes rotated log files older than 7 days (called at start-up). */
  async prune(now = Date.now()): Promise<void> {
    let names: string[] = [];
    try {
      names = await fsp.readdir(this.dir);
    } catch {
      return;
    }
    for (const name of names) {
      if (!/^[a-z]+(\.\d)?\.log$/.test(name)) continue;
      const full = join(this.dir, name);
      try {
        const st = await fsp.lstat(full);
        if (st.isFile() && now - st.mtimeMs > LOG_FILE_MAX_AGE_MS) await fsp.rm(full, { force: true });
      } catch {
        // Ignore files that vanish while pruning.
      }
    }
  }

  private async rotate(service: ServiceId): Promise<void> {
    const base = join(this.dir, `${service}.log`);
    await fsp.rm(join(this.dir, `${service}.${LOG_FILE_KEEP}.log`), { force: true });
    for (let i = LOG_FILE_KEEP - 1; i >= 1; i--) await fsp.rename(join(this.dir, `${service}.${i}.log`), join(this.dir, `${service}.${i + 1}.log`)).catch(() => undefined);
    await fsp.rename(base, join(this.dir, `${service}.1.log`)).catch(() => undefined);
  }

  private open(service: ServiceId) {
    const path = join(this.dir, `${service}.log`);
    let size = 0;
    try {
      size = statSync(path).size;
    } catch {
      size = 0;
    }
    // SECURITY: owner-only log files (CWE-276); appending only.
    const stream = createWriteStream(path, { flags: "a", mode: 0o600 });
    stream.on("error", () => this.streams.delete(service));
    const slot = { stream, size };
    this.streams.set(service, slot);
    return slot;
  }

  /** Writes one already-cleaned entry. Errors are swallowed: logging must never stop a service. */
  write(entry: LogEntry): void {
    const line = `${new Date(entry.ts).toISOString()} ${entry.stream} ${entry.line}\n`;
    const pending = this.rotating.get(entry.service);
    if (pending) {
      if (pending.length < 1000) pending.push(line);
      return;
    }
    const slot = this.streams.get(entry.service) ?? this.open(entry.service);
    slot.size += Buffer.byteLength(line);
    slot.stream.write(line);
    if (slot.size > LOG_FILE_ROTATE_BYTES) {
      this.streams.delete(entry.service);
      const queue: string[] = [];
      this.rotating.set(entry.service, queue);
      slot.stream.end(() => {
        void this.rotate(entry.service).finally(() => {
          this.rotating.delete(entry.service);
          const next = this.open(entry.service);
          for (const l of queue) {
            next.size += Buffer.byteLength(l);
            next.stream.write(l);
          }
        });
      });
    }
  }

  close(): void {
    for (const { stream } of this.streams.values()) stream.end();
    this.streams.clear();
  }
}
