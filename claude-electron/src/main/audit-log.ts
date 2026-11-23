/**
 * File: claude-electron/src/main/audit-log.ts
 * Purpose: The append-only activity (audit) log: one JSON object per line in `audit.jsonl`, each linked to the
 *          one before it by SHA-256 (claude-ui shared/audit.ts). Rotated at 5 MB with 5 old files kept; the first
 *          entry of a new file links to the last entry of the old one, so the chain continues across files.
 * Inputs: decisions and actions recorded by the shell (approvals, service starts, saved settings, keys).
 * Outputs: entries for the Activity view, a verification result, and an `onEntry` callback for live events.
 * Security:
 *  - Records who-what-when for every security-relevant action and every approval decision with a timestamp
 *    (NIST SP 800-53 AU-2, AU-3, AU-8; STIG APSC-DV-000830 audit records).
 *  - Tamper evidence through the hash chain (AU-9, AU-10); verification re-reads every kept file.
 *  - Fields are cleaned of control characters and capped by `chainEntry` (CWE-117 log injection, CWE-400).
 *  - The file is opened with O_APPEND|O_NOFOLLOW and mode 0600 (CWE-59, CWE-276); one writer at a time
 *    (single-instance app plus an in-process queue), so entries never interleave.
 *  - SHA-256 from Node's crypto (OpenSSL; FIPS 140-3 capable when Node runs in FIPS mode, NIST SC-13).
 * Dependencies: node:fs, node:crypto, claude-ui shared/audit.ts and canonical.ts.
 */

import { createHash } from "node:crypto";
import { constants as FS, promises as fsp } from "node:fs";
import type { AuditEntry } from "../../../claude-ui/src/bridge/types.ts";
import { chainEntry, verifyChain, type ChainCheck, type NewAuditEntry, type Sha256Hex } from "../../../claude-ui/src/shared/audit.ts";
import { AUDIT_KEEP_FILES, AUDIT_ROTATE_BYTES } from "./limits.ts";

/** SHA-256 (hex) of UTF-8 text with Node's crypto. */
export const nodeSha256Hex: Sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");

const DECISIONS = new Set(["allowed", "declined", "expired", "auto", "failed"]);
const HEX64 = /^[0-9a-f]{64}$/;

/** Parses one stored line; returns null for anything that is not a well-formed entry. */
export function parseAuditLine(line: string): AuditEntry | null {
  let v: unknown;
  try {
    v = JSON.parse(line);
  } catch {
    return null;
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const e = v as Record<string, unknown>;
  const ok =
    Number.isSafeInteger(e.seq) && (e.seq as number) > 0 &&
    typeof e.ts === "number" && Number.isFinite(e.ts) &&
    typeof e.action === "string" && typeof e.target === "string" && typeof e.detail === "string" &&
    typeof e.decision === "string" && DECISIONS.has(e.decision) &&
    typeof e.digest === "string" && HEX64.test(e.digest) &&
    typeof e.prev === "string" && HEX64.test(e.prev);
  if (!ok) return null;
  return { seq: e.seq as number, ts: e.ts as number, action: e.action as string, target: e.target as string, decision: e.decision as AuditEntry["decision"], detail: e.detail as string, digest: e.digest as string, prev: e.prev as string };
}

interface ParsedFile {
  entries: AuditEntry[];
  /** Position (1-based line number) of the first line that could not be parsed, or null. */
  badLine: number | null;
}

async function readAuditFile(path: string): Promise<ParsedFile> {
  let text: string;
  try {
    // Files are rotated at AUDIT_ROTATE_BYTES; anything far larger was not written by this app.
    const st = await fsp.lstat(path);
    if (!st.isFile() || st.size > AUDIT_ROTATE_BYTES * 2) return { entries: [], badLine: 1 };
    text = await fsp.readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { entries: [], badLine: null };
    throw error;
  }
  const entries: AuditEntry[] = [];
  let badLine: number | null = null;
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  for (const [i, line] of lines.entries()) {
    const e = parseAuditLine(line);
    if (e) entries.push(e);
    else if (badLine === null) badLine = i + 1;
  }
  return { entries, badLine };
}

export interface AuditLogOptions {
  /** Path of the current file, for example `<data>/audit.jsonl`. */
  path: string;
  sha256?: Sha256Hex;
  rotateBytes?: number;
  keepFiles?: number;
  now?: () => number;
  /** Called after each entry is written (the shell forwards it to the renderer as an `audit` event). */
  onEntry?: (entry: AuditEntry) => void;
}

/** Archive name for rotation index `i` (1 = newest archive). */
export function archivePath(path: string, i: number): string {
  return path.replace(/\.jsonl$/, "") + `.${i}.jsonl`;
}

export class AuditLog {
  private readonly opts: Required<Omit<AuditLogOptions, "onEntry">> & Pick<AuditLogOptions, "onEntry">;
  private entries: AuditEntry[] = [];
  private size = 0;
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(opts: AuditLogOptions) {
    this.opts = { sha256: nodeSha256Hex, rotateBytes: AUDIT_ROTATE_BYTES, keepFiles: AUDIT_KEEP_FILES, now: Date.now, ...opts };
  }

  /** Opens (or creates on first append) the log at `opts.path`. */
  static async open(opts: AuditLogOptions): Promise<AuditLog> {
    const log = new AuditLog(opts);
    const parsed = await readAuditFile(opts.path);
    log.entries = parsed.entries;
    try {
      log.size = (await fsp.lstat(opts.path)).size;
    } catch {
      log.size = 0;
    }
    if (log.entries.length === 0) {
      // A fresh file after rotation continues from the newest archive, so the chain is unbroken.
      const archive = await readAuditFile(archivePath(opts.path, 1));
      const last = archive.entries.at(-1);
      if (last) log.entries = [last];
      log.archiveTail = last ?? null;
    }
    return log;
  }

  /** Last entry of the previous file, used only to continue the chain right after a rotation or restart. */
  private archiveTail: AuditEntry | null = null;

  private serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /** Appends one entry and returns it with `seq`, `ts` and `prev` filled in. */
  append(fields: NewAuditEntry): Promise<AuditEntry> {
    return this.serial(async () => {
      const last = this.entries.at(-1) ?? null;
      const entry = await chainEntry(last, fields, this.opts.sha256, this.opts.now());
      const line = `${JSON.stringify(entry)}\n`;
      const bytes = Buffer.byteLength(line);
      if (this.size > 0 && this.size + bytes > this.opts.rotateBytes) await this.rotate();
      // SECURITY: append-only, no symlink following, owner-only mode on create (CWE-59, CWE-276, AU-9).
      const handle = await fsp.open(this.opts.path, FS.O_WRONLY | FS.O_APPEND | FS.O_CREAT | (FS.O_NOFOLLOW ?? 0), 0o600);
      try {
        await handle.write(line);
        await handle.sync();
      } finally {
        await handle.close();
      }
      this.size += bytes;
      if (this.archiveTail && this.entries.length === 1 && this.entries[0] === this.archiveTail) this.entries = [];
      this.archiveTail = null;
      this.entries.push(entry);
      this.opts.onEntry?.(entry);
      return entry;
    });
  }

  private async rotate(): Promise<void> {
    const { path, keepFiles } = this.opts;
    await fsp.rm(archivePath(path, keepFiles), { force: true });
    for (let i = keepFiles - 1; i >= 1; i--) {
      try {
        await fsp.rename(archivePath(path, i), archivePath(path, i + 1));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    await fsp.rename(path, archivePath(path, 1));
    // Keep only the newest entry in memory: the next entry links to it.
    const last = this.entries.at(-1);
    this.entries = last ? [last] : [];
    this.archiveTail = last ?? null;
    this.size = 0;
  }

  /** Newest entries first, at most `limit` (current file only; older entries are in the archives). */
  list(limit: number): Promise<AuditEntry[]> {
    return this.serial(async () => {
      const own = this.archiveTail ? this.entries.filter((e) => e !== this.archiveTail) : this.entries;
      return own.slice(-limit).reverse();
    });
  }

  /** Re-reads every kept file, oldest first, and checks the whole chain. */
  verify(): Promise<ChainCheck> {
    return this.serial(async () => {
      const all: AuditEntry[] = [];
      for (let i = this.opts.keepFiles; i >= 0; i--) {
        const file = i === 0 ? this.opts.path : archivePath(this.opts.path, i);
        const parsed = await readAuditFile(file);
        if (parsed.badLine !== null) {
          // A line that is not a valid entry is a break at the entry that should have been there.
          const before = parsed.entries.slice(0, parsed.badLine - 1).at(-1) ?? all.at(-1);
          return { ok: false, entries: all.length + parsed.entries.length, brokenAt: (before?.seq ?? 0) + 1 };
        }
        all.push(...parsed.entries);
      }
      return verifyChain(all, this.opts.sha256);
    });
  }
}
