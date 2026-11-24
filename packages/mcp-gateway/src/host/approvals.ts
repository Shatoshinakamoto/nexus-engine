// =============================================================================
// File: packages/mcp-gateway/src/host/approvals.ts
// Purpose: "Ask the owner" approvals for chosen write and destructive MCP tools (desktop plan section 8, backend
//          idea 11). A call to such a tool is not run; it is held as a pending approval and the gateway answers
//          HTTP 202 with the approval id. The owner's app (NEXUS Desktop) lists pending approvals with its own
//          approver token and approves or declines each one. The caller then sends the same call again with
//          `approval_id`; the gateway runs it once, only if server, tool and arguments are exactly the approved ones.
// Inputs: tool calls from the proxy (gateway token); decisions from the desktop (approver token, a different
//         secret). Outputs: pending lists, decisions, one-time grants.
// Security controls:
//   - Separation of duties (NIST AC-5): the caller's token cannot approve; only the approver token can, and the
//     two must differ (checked in parseGatewayConfig).
//   - Binding (CWE-345, CWE-367): an approval covers one SHA-256 digest of server, tool and canonical arguments;
//     a changed argument needs a new approval. Each grant is used once (CWE-294 replay) and expires.
//   - Ids are 128-bit CSPRNG values (CWE-330); lookups are by exact id.
//   - Bounded (CWE-400, CWE-770): at most MAX_PENDING pending approvals; pending ones expire after
//     APPROVAL_TTL_MS; decided ones are dropped when used or expired.
// Dependencies: node:crypto only.
// =============================================================================

import { createHash, randomBytes } from 'node:crypto';

/** Pending approvals at once; a further call that needs approval gets HTTP 503. */
export const MAX_PENDING = 16;
/** How long a pending or approved request stays valid, in milliseconds (5 minutes). */
export const APPROVAL_TTL_MS = 5 * 60 * 1000;

export type ApprovalStatus = 'pending' | 'approved' | 'declined';

export interface ApprovalView {
  id: string;
  server: string;
  tool: string;
  /** The exact arguments that would run, so the owner sees what they approve. */
  arguments: Record<string, unknown>;
  status: ApprovalStatus;
  created_at: number;
  expires_at: number;
}

interface Entry extends ApprovalView {
  digest: string;
}

/** JSON with object keys sorted at every level, so equal arguments always give the same digest. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson((value as Record<string, unknown>)[k])}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/** SHA-256 over server, tool and canonical arguments: what one approval covers. */
export function callDigest(server: string, tool: string, args: Record<string, unknown>): string {
  return createHash('sha256').update(canonicalJson({ server, tool, arguments: args })).digest('hex');
}

export class ApprovalQueue {
  private readonly entries = new Map<string, Entry>();

  constructor(private readonly now: () => number = Date.now) {}

  private sweep(): void {
    const t = this.now();
    for (const [id, e] of this.entries) if (e.expires_at <= t) this.entries.delete(id);
  }

  /** Holds a call for approval. Returns null when MAX_PENDING approvals are already waiting. */
  request(server: string, tool: string, args: Record<string, unknown>): ApprovalView | null {
    this.sweep();
    const pending = [...this.entries.values()].filter((e) => e.status === 'pending').length;
    if (pending >= MAX_PENDING) return null;
    const created = this.now();
    // SECURITY: 128-bit id from the CSPRNG, so an id cannot be guessed (CWE-330).
    const id = randomBytes(16).toString('hex');
    const entry: Entry = {
      id, server, tool, arguments: structuredClone(args), status: 'pending',
      created_at: created, expires_at: created + APPROVAL_TTL_MS, digest: callDigest(server, tool, args),
    };
    this.entries.set(id, entry);
    return this.view(entry);
  }

  private view(e: Entry): ApprovalView {
    const { digest: _digest, ...rest } = e;
    return { ...rest, arguments: structuredClone(e.arguments) };
  }

  /** Pending approvals, oldest first. */
  pending(): ApprovalView[] {
    this.sweep();
    return [...this.entries.values()].filter((e) => e.status === 'pending')
      .sort((a, b) => a.created_at - b.created_at).map((e) => this.view(e));
  }

  /** Records the owner's decision. Returns false for an unknown, expired or already decided id. */
  decide(id: string, decision: 'approve' | 'decline'): boolean {
    this.sweep();
    const e = this.entries.get(id);
    if (!e || e.status !== 'pending') return false;
    if (decision === 'decline') {
      this.entries.delete(id);
      return true;
    }
    e.status = 'approved';
    return true;
  }

  /**
   * Uses an approval for a call. True only when the id was approved, has not expired or been used, and the call is
   * exactly the approved one; the grant is removed either way once it matched an approved id (one use).
   */
  consume(id: string, server: string, tool: string, args: Record<string, unknown>): boolean {
    this.sweep();
    const e = this.entries.get(id);
    if (!e || e.status !== 'approved') return false;
    // SECURITY: the grant is spent on the first attempt, so a mismatched call cannot probe it repeatedly (CWE-294).
    this.entries.delete(id);
    return e.digest === callDigest(server, tool, args);
  }
}

/** A valid approval id: 32 lowercase hex characters. */
export function isApprovalId(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{32}$/.test(value);
}
