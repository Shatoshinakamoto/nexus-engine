/**
 * File: claude-ui/src/lib/needsYou.ts
 * Purpose: SHP-19, the notification of the needs-you list: one call each half minute from the status bar, and a short
 *          message when more things wait than before.
 * Security: the message is the shell's number sentence only, never a title or a question (CWE-200, NIST AC-11): others
 *          may see the screen. Nothing is answered here.
 */
import type { Bridge } from "../bridge/types";
import type { NeedsYouList } from "../bridge/needs-you-types";
import { t } from "../strings/en";

export const POLL_MS = 30_000;

/** Reads the list, or null when it cannot be read. */
export async function readNeedsYou(bridge: Bridge, all = false): Promise<NeedsYouList | null> {
  const r = await bridge.develop.act("needsYou", { all }).catch(() => null);
  const v = r?.ok ? (r.value as unknown as NeedsYouList) : null;
  return v && Array.isArray(v.rows) && Number.isInteger(v.waiting) ? v : null;
}

/** The message to show when the count went from `before` (null = first look) to `list.waiting`; "" = none. */
export function noticeFor(before: number | null, list: NeedsYouList): string {
  // Built here from the number, so a changed answer of the shell cannot bring text in.
  if (list.waiting <= (before ?? 0)) return "";
  return list.waiting === 1 ? t("needs.one") : t("needs.many", { n: String(list.waiting) });
}
