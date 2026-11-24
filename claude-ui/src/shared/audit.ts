/**
 * File: claude-ui/src/shared/audit.ts
 * Purpose: Builds and checks the hash chain of the activity (audit) log. Each entry stores `prev`, the SHA-256 of
 *          the previous entry's canonical JSON, so removing, reordering or editing any entry breaks every link
 *          after it. claude-electron's main process uses these functions with Node's crypto; the demo bridge uses
 *          them with Web Crypto; claude-rust mirrors them in `core/src/audit.rs` with a parity test.
 * Inputs: audit entries (from the shell's log file) and a SHA-256 function supplied by the caller.
 * Outputs: new entries with `seq` and `prev` filled in, and a verification result.
 * Security:
 *  - Tamper evidence for the audit trail (NIST AU-9 protection of audit information, AU-10 non-repudiation,
 *    ASVS V7.3.3). The chain detects changes; it cannot stop someone with write access from rewriting the whole
 *    file, so the shell also keeps the file owner-only and the plan's backup export copies it (plan §4.7).
 *  - Hashing covers the canonical JSON of every field, so key order or whitespace cannot hide an edit (CWE-347).
 *  - SHA-256 only (FIPS 180-4); the hash function is injected so no crypto is implemented here.
 * Dependencies: ./canonical (canonical JSON).
 */

import type { AuditEntry } from "../bridge/types";
import { auditEntryText, canonicalJson, GENESIS_HASH } from "./canonical";

/** A SHA-256 implementation returning lowercase hex (Node `createHash`, Web Crypto, or a test double). */
export type Sha256Hex = (text: string) => string | Promise<string>;

/** Fields the caller supplies for a new entry; `seq`, `ts` and `prev` are filled in by `chainEntry`. */
export type NewAuditEntry = Pick<AuditEntry, "action" | "target" | "decision" | "detail" | "digest">;

/** Longest text kept in `target` and `detail`, so one entry cannot grow the log without bound (CWE-400). */
export const MAX_AUDIT_FIELD = 500;

/** Removes control characters so an entry cannot forge extra lines in an exported log (CWE-117 log injection). */
export function cleanField(text: string): string {
  return String(text).replace(/[\u0000-\u001f\u007f]+/g, " ").slice(0, MAX_AUDIT_FIELD);
}

/**
 * Returns the SHA-256 (hex) of the canonical request an approval decision applies to.
 * @param action the bridge action, for example "proxy.toolsExecute".
 * @param body the validated request body.
 */
export async function requestDigest(action: string, body: unknown, sha256: Sha256Hex): Promise<string> {
  return sha256(canonicalJson({ action, body: body ?? null }));
}

/**
 * Creates the next entry of the chain.
 * @param last the newest existing entry, or null for an empty log.
 * @param fields what happened.
 * @param sha256 hash function.
 * @param now clock (milliseconds since the epoch), injectable for tests.
 */
export async function chainEntry(last: AuditEntry | null, fields: NewAuditEntry, sha256: Sha256Hex, now = Date.now()): Promise<AuditEntry> {
  const prev = last ? await sha256(auditEntryText(last)) : GENESIS_HASH;
  return {
    seq: (last?.seq ?? 0) + 1,
    // SECURITY: time never goes backwards inside the chain, even if the system clock is changed (AU-8).
    ts: Math.max(now, last?.ts ?? 0),
    action: cleanField(fields.action),
    target: cleanField(fields.target),
    decision: fields.decision,
    detail: cleanField(fields.detail),
    digest: fields.digest,
    prev,
  };
}

export interface ChainCheck {
  ok: boolean;
  entries: number;
  /** `seq` of the first entry whose link or numbering does not match, or null when the chain is intact. */
  brokenAt: number | null;
}

/**
 * Re-computes every link. Entries may be given in any order; they are checked oldest first.
 * @returns ok:true when every `prev` matches the hash of the entry before it and `seq` increases by one.
 */
export async function verifyChain(entries: readonly AuditEntry[], sha256: Sha256Hex): Promise<ChainCheck> {
  const sorted = [...entries].sort((a, b) => a.seq - b.seq);
  let expectedPrev = GENESIS_HASH;
  let expectedSeq = sorted[0]?.seq ?? 1;
  // A log that was rotated starts at a later seq; its first `prev` then links to the archived file, which the
  // shell checks separately. Only a log that starts at seq 1 must start from the genesis hash.
  const rotated = expectedSeq !== 1;
  for (const [i, e] of sorted.entries()) {
    if (e.seq !== expectedSeq) return { ok: false, entries: sorted.length, brokenAt: e.seq };
    if (!(i === 0 && rotated) && e.prev !== expectedPrev) return { ok: false, entries: sorted.length, brokenAt: e.seq };
    expectedPrev = await sha256(auditEntryText(e));
    expectedSeq = e.seq + 1;
  }
  return { ok: true, entries: sorted.length, brokenAt: null };
}

/** SHA-256 through Web Crypto (browser preview, Tauri webview tests). */
export async function webSha256Hex(text: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
