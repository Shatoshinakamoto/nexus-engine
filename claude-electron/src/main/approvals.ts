/**
 * File: claude-electron/src/main/approvals.ts
 * Purpose: Native confirmations for sensitive actions (plan section 4.3). The shell, not the renderer, decides
 *          that an action needs the person's consent, shows a native dialog, binds the decision to a SHA-256
 *          digest of the exact request, and writes the decision to the audit log.
 * Inputs: an action name, a short title and details built by the shell from the validated request (the details
 *         quote renderer-supplied values such as tool names and arguments, so they are cleaned here).
 * Outputs: "allowed" | "declined" | "expired", plus an audit entry for every decision.
 * Security:
 *  - There is no bridge method that approves anything; a compromised renderer can only ask, and the person
 *    answers in a dialog the renderer cannot draw over or click (CWE-862 missing authorization, NIST AC-3, AC-6).
 *  - The dialog defaults to Cancel, closes as "expired" after 120 s, and only one dialog is shown at a time, with
 *    at most 5 waiting, so a flood of requests cannot trick or wear down the person (CWE-451 UI misrepresentation,
 *    CWE-400).
 *  - Quoted values lose control characters and are shortened, so they cannot push the real question off screen
 *    or fake extra lines (CWE-451, CWE-117).
 *  - Each decision is audited with the request digest (NIST AU-2, AU-3, AU-10): the log shows exactly which
 *    request was allowed.
 * Dependencies: claude-ui shared/audit.ts (requestDigest), ./audit-log, ./limits, ./errors.
 */

import type { AuditEntry } from "../../../claude-ui/src/bridge/types.ts";
import { requestDigest } from "../../../claude-ui/src/shared/audit.ts";
import type { AuditLog } from "./audit-log.ts";
import { nodeSha256Hex } from "./audit-log.ts";
import { fail } from "./errors.ts";
import { APPROVAL_TIMEOUT_MS, MAX_PENDING_APPROVALS } from "./limits.ts";

export type Decision = "allowed" | "declined" | "expired";

export interface ApprovalRequest {
  /** Bridge action, for example "proxy.toolsExecute" or "config.set". */
  action: string;
  /** What the action applies to, shown in the dialog and stored in the audit entry ("filesystem:write_file"). */
  target: string;
  /** The question, verb first ("Run the tool filesystem:write_file?"). */
  title: string;
  /** Plain-English detail lines: what will happen, quoted values. */
  detail: string[];
  /** The validated request the decision applies to; its canonical SHA-256 is recorded. */
  body: unknown;
  /** Label of the button that allows the action (default "Allow once"). */
  allowLabel?: string;
}

/** What the native dialog layer must provide (Electron's dialog in the app; a stub in tests). */
export interface DialogPort {
  /**
   * Shows a modal question; resolves true only when the person chose the allow button.
   * @param signal aborts the dialog (treated as "expired").
   */
  confirm(q: { title: string; message: string; detail: string; allowLabel: string; signal: AbortSignal }): Promise<boolean>;
}

// Dialog limits: at most 12 detail lines of at most 300 characters each, so a request cannot fill the screen.
// TODO(security): longer lines are cut with an ellipsis and further lines are left out; wrap or page them instead
// so nothing that decides what runs is hidden (planned for PR 4c; docs/features/claude-desktop.md section 6).
const MAX_DETAIL_LINE = 300;
const MAX_DETAIL_LINES = 12;

/** Cleans one value quoted in a dialog: no control characters, at most `max` characters. */
export function quote(value: unknown, max = 120): string {
  const text = typeof value === "string" ? value : JSON.stringify(value) ?? String(value);
  const flat = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, " ").trim();
  // SECURITY: line and paragraph separators (U+2028, U+2029) and bidirectional-override characters (U+202A–202E,
  // U+2066–2069) are removed too, so a quoted name cannot add lines, display reversed or hide part of itself
  // (CWE-451, "Trojan Source" style spoofing). They are written as escapes so this file itself contains none.
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

export class Approvals {
  private pending = 0;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly dialog: DialogPort,
    private readonly audit: AuditLog,
    private readonly timeoutMs = APPROVAL_TIMEOUT_MS,
  ) {}

  /**
   * Asks the person and records the answer.
   * @returns the decision; the caller must run the action only for "allowed".
   * @throws BridgeError E_BUSY when too many confirmations are already waiting.
   */
  async request(req: ApprovalRequest): Promise<{ decision: Decision; entry: AuditEntry; digest: string }> {
    // SECURITY: bounded queue so a renderer cannot stack up dialogs without end (CWE-400).
    if (this.pending >= MAX_PENDING_APPROVALS) fail("E_BUSY", "Too many confirmations are waiting. Answer the open one first.");
    this.pending++;
    try {
      const digest = await requestDigest(req.action, req.body, nodeSha256Hex);
      const decision = await this.serial(() => this.ask(req, digest));
      const entry = await this.audit.append({
        action: req.action,
        target: quote(req.target, 200),
        decision,
        detail: decision === "allowed" ? "Allowed in the confirmation dialog" : decision === "declined" ? "Declined in the confirmation dialog" : "No answer within 120 seconds",
        digest,
      });
      return { decision, entry, digest };
    } finally {
      this.pending--;
    }
  }

  private serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(task, task);
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async ask(req: ApprovalRequest, digest: string): Promise<Decision> {
    const controller = new AbortController();
    let expired = false;
    // The timer starts when the dialog is shown, so a queued request gets the full time.
    const timer = setTimeout(() => {
      expired = true;
      controller.abort();
    }, this.timeoutMs);
    try {
      const lines = req.detail.slice(0, MAX_DETAIL_LINES).map((l) => quote(l, MAX_DETAIL_LINE));
      lines.push("", `Request ${digest.slice(0, 12)} · recorded in Activity`);
      const allowed = await this.dialog.confirm({
        title: "NEXUS Desktop",
        message: quote(req.title, 160),
        detail: lines.join("\n"),
        allowLabel: req.allowLabel ?? "Allow once",
        signal: controller.signal,
      });
      if (expired) return "expired";
      return allowed ? "allowed" : "declined";
    } catch {
      // SECURITY: fail closed; a dialog error never counts as consent (CWE-636).
      return expired ? "expired" : "declined";
    } finally {
      clearTimeout(timer);
    }
  }
}
