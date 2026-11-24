/**
 * File: claude-electron/src/main/approvals.ts
 * Purpose: Native confirmations for sensitive actions (plan section 4.3). The shell, not the renderer, decides
 *          that an action needs the person's consent, shows a native dialog, binds the decision to a SHA-256
 *          digest of the exact request, and writes the decision to the audit log.
 * Inputs: an action name, a short title and details built by the shell from the validated request (the details
 *         quote renderer-supplied values such as tool names and arguments, so they are cleaned here).
 * Outputs: "allowed" | "declined" | "expired", plus an audit entry for every decision, and the list of waiting
 *          confirmations for the approvals inbox in Activity (PR 4c).
 * Security:
 *  - There is no bridge method that approves anything; a compromised renderer can only ask, and the person
 *    answers in a dialog the renderer cannot draw over or click (CWE-862 missing authorization, NIST AC-3, AC-6).
 *  - The dialog defaults to Cancel, closes as "expired" after 120 s, and only one dialog is shown at a time, with
 *    at most 5 waiting, so a flood of requests cannot trick or wear down the person (CWE-451 UI misrepresentation,
 *    CWE-400).
 *  - Detail lines lose control, separator and bidi characters, so they cannot fake extra lines or display
 *    reversed (CWE-451, CWE-117). They are never cut: long lines are wrapped and long requests are shown on pages
 *    of 12 lines, with "Next page" on every page but the last and the allow button only on the last page
 *    (shared/approval-pages.ts). A request that needs more than 8 pages is refused and recorded, so nobody is
 *    asked to approve something they cannot read in full (CWE-451, fail closed CWE-636).
 *  - Every page has the full answer time, Cancel on any page declines, and a closed or failed page never counts
 *    as consent (CWE-636).
 *  - The approvals inbox can only list and decline waiting confirmations: declining never grants anything, so
 *    the window may do it, while allowing stays in the native dialog (NIST AC-3, CWE-862).
 *  - Each decision is audited with the request digest (NIST AU-2, AU-3, AU-10): the log shows exactly which
 *    request was allowed.
 * Dependencies: claude-ui shared/audit.ts (requestDigest), shared/approval-pages.ts (page layout), node:crypto
 *               (randomUUID for inbox ids), ./audit-log, ./limits, ./errors.
 */

import { randomUUID } from "node:crypto";
import type { AuditEntry, PendingApproval } from "../../../claude-ui/src/bridge/types.ts";
import { cleanDialogText, dialogPageLine, layoutDialogDetail, tooLongToShow } from "../../../claude-ui/src/shared/approval-pages.ts";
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
  /** Plain-English detail lines: what will happen, quoted values in full. */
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
   * @param signal aborts the dialog (treated as "expired", or as declined when the person declined in Activity).
   */
  confirm(q: { title: string; message: string; detail: string; allowLabel: string; signal: AbortSignal }): Promise<boolean>;
}

/** Longest question in a dialog's title line; a longer one is also shown in full in the details. */
const MAX_TITLE = 160;

/** Label of the button that moves to the next page of a long confirmation. */
export const NEXT_PAGE_LABEL = "Next page";

/** Cleans one value quoted in a dialog title or an audit field: no control characters, at most `max` characters. */
export function quote(value: unknown, max = 120): string {
  const text = typeof value === "string" ? value : JSON.stringify(value) ?? String(value);
  // SECURITY: control, line-separator and bidi characters go (CWE-451, CWE-117); see shared/approval-pages.ts.
  const flat = cleanDialogText(text);
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** A confirmation that is waiting or on screen, as the approvals inbox needs it. */
interface Waiting {
  item: PendingApproval;
  controller: AbortController;
  /** Set when the person declined it in Activity. */
  declinedInInbox: boolean;
}

export class Approvals {
  private chain: Promise<unknown> = Promise.resolve();
  private readonly waiting = new Map<string, Waiting>();

  /**
   * @param dialog the native dialog layer.
   * @param audit the activity log every decision is written to.
   * @param timeoutMs time to answer one page (120 s).
   * @param onChange called with the inbox list whenever a confirmation starts waiting, shows or ends (the shell
   *        sends it to the window as the `approvals` event).
   */
  constructor(
    private readonly dialog: DialogPort,
    private readonly audit: AuditLog,
    private readonly timeoutMs = APPROVAL_TIMEOUT_MS,
    private readonly onChange: (items: PendingApproval[]) => void = () => {},
  ) {}

  /** The waiting confirmations, oldest first (bridge `approvals.pending`). */
  pending(): PendingApproval[] {
    return [...this.waiting.values()].map((w) => ({ ...w.item }));
  }

  /**
   * Declines a waiting confirmation from the approvals inbox (bridge `approvals.decline`). A dialog on screen is
   * closed; a queued one is never shown.
   * @returns true when the id named a waiting confirmation.
   * Security: declining never grants anything, so the window may ask for it (CWE-862 does not apply to a deny).
   */
  decline(id: string): boolean {
    const w = this.waiting.get(id);
    if (!w || w.declinedInInbox) return false;
    w.declinedInInbox = true;
    w.controller.abort();
    return true;
  }

  /**
   * Asks the person and records the answer.
   * @returns the decision; the caller must run the action only for "allowed".
   * @throws BridgeError E_BUSY when too many confirmations are already waiting; E_TOO_LARGE when the request is
   *         too long to show in full (the refusal is recorded, and nothing is shown).
   */
  async request(req: ApprovalRequest): Promise<{ decision: Decision; entry: AuditEntry; digest: string }> {
    // SECURITY: bounded queue so a renderer cannot stack up dialogs without end (CWE-400).
    if (this.waiting.size >= MAX_PENDING_APPROVALS) fail("E_BUSY", "Too many confirmations are waiting. Answer the open one first.");
    // The question is shortened to fit the dialog's title line; when it was, it is repeated in full above the
    // details, so a long name in it is still shown whole (CWE-451).
    const question = cleanDialogText(req.title);
    const layout = layoutDialogDetail(question.length > MAX_TITLE ? [`Question in full: ${question}`, ...req.detail] : req.detail);
    const id = randomUUID();
    const w: Waiting = {
      item: { id, action: req.action, target: quote(req.target, 200), title: quote(req.title, MAX_TITLE), since: Date.now(), shown: false },
      controller: new AbortController(),
      declinedInInbox: false,
    };
    this.waiting.set(id, w);
    this.changed();
    try {
      const digest = await requestDigest(req.action, req.body, nodeSha256Hex);
      if (!layout.ok) {
        // SECURITY: a request that cannot be shown in full is refused, never shown in part (CWE-451, CWE-636).
        await this.audit.append({ action: req.action, target: quote(req.target, 200), decision: "declined", detail: `Refused: too long to show in full (${layout.lines} lines)`, digest });
        fail("E_TOO_LARGE", tooLongToShow(layout.lines));
      }
      const decision = await this.serial(() => this.ask(req, layout.pages, digest, w));
      const detail =
        decision === "allowed" ? "Allowed in the confirmation dialog" : decision === "expired" ? "No answer within 120 seconds" : w.declinedInInbox ? "Declined in Activity" : "Declined in the confirmation dialog";
      const entry = await this.audit.append({ action: req.action, target: quote(req.target, 200), decision, detail, digest });
      return { decision, entry, digest };
    } finally {
      this.waiting.delete(id);
      this.changed();
    }
  }

  private changed(): void {
    try {
      this.onChange(this.pending());
    } catch {
      // The inbox is a view; failing to update it never changes a decision.
    }
  }

  private serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(task, task);
    this.chain = run.catch(() => undefined);
    return run;
  }

  private async ask(req: ApprovalRequest, pages: string[][], digest: string, w: Waiting): Promise<Decision> {
    // A confirmation declined in Activity while it waited is never shown.
    if (w.declinedInInbox) return "declined";
    w.item.shown = true;
    this.changed();
    const footer = `Request ${digest.slice(0, 12)} · recorded in Activity`;
    for (let page = 0; page < pages.length; page++) {
      const last = page === pages.length - 1;
      const lines = [...pages[page], ""];
      const pageLine = dialogPageLine(page + 1, pages.length);
      if (pageLine) lines.push(pageLine);
      lines.push(footer);
      const answer = await this.askPage(
        {
          title: "NEXUS Desktop",
          message: quote(req.title, MAX_TITLE),
          detail: lines.join("\n"),
          // SECURITY: the allow button is only on the last page, after every line was shown (CWE-451).
          allowLabel: last ? req.allowLabel ?? "Allow once" : NEXT_PAGE_LABEL,
        },
        w,
      );
      if (answer !== "allowed") return answer;
    }
    return "allowed";
  }

  /** Shows one page; the timer starts when the page is shown, so every page gets the full time. */
  private async askPage(q: { title: string; message: string; detail: string; allowLabel: string }, w: Waiting): Promise<Decision> {
    let expired = false;
    const pageController = new AbortController();
    // A decline in Activity closes the page on screen.
    const onInboxDecline = () => pageController.abort();
    w.controller.signal.addEventListener("abort", onInboxDecline, { once: true });
    const timer = setTimeout(() => {
      expired = true;
      pageController.abort();
    }, this.timeoutMs);
    try {
      if (w.declinedInInbox) return "declined";
      const allowed = await this.dialog.confirm({ ...q, signal: pageController.signal });
      if (w.declinedInInbox) return "declined";
      if (expired) return "expired";
      return allowed ? "allowed" : "declined";
    } catch {
      // SECURITY: fail closed; a dialog error never counts as consent (CWE-636).
      return w.declinedInInbox ? "declined" : expired ? "expired" : "declined";
    } finally {
      clearTimeout(timer);
      w.controller.signal.removeEventListener("abort", onInboxDecline);
    }
  }
}
