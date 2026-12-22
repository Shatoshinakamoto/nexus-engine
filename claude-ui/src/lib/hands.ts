/**
 * File: claude-ui/src/lib/hands.ts
 * Purpose: Pure helpers for the "Remote hands" card (components/RemoteHands.tsx; nexus-p2p-network plan row ENW-33,
 *          docs/features/remote-hands-presence.md): read the runtime's presence answer safely and build the
 *          provider command line the owner copies.
 * Inputs: the runtime's `GET /v1/nexus/hands/presence` JSON (untrusted shape: every field is checked).
 * Outputs: a checked state object and display strings; no I/O.
 * Security:
 *  - A malformed answer is "unknown", never "away": the card must not tell the person remote hands are stopped
 *    or allowed when it does not know (fail toward the person, CWE-636).
 *  - The file path is shown as plain text and bounded in length; it is never used to build a request (CWE-79,
 *    CWE-73). Inside the copied command it is wrapped in double quotes and refused if it holds a quote, a
 *    control character or a line break, so a strange path cannot add arguments (CWE-88).
 * Dependencies: none.
 */

/** What the card knows about the switch. `here: null` means the answer could not be trusted. */
export interface HandsPresence {
  here: boolean | null;
  file: string;
}

const MAX_PATH = 1024;

/**
 * Checks the runtime's answer.
 * @param data - JSON from `handsPresenceGet` / `handsPresenceHere` / `handsPresenceAway`.
 * @returns the state; `here` is null and `file` empty when the shape is wrong.
 */
export function readPresence(data: unknown): HandsPresence {
  const o = data && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : {};
  const here = typeof o.here === "boolean" ? o.here : null;
  const file = typeof o.file === "string" && o.file.length > 0 && o.file.length <= MAX_PATH ? o.file : "";
  return { here, file: here === null ? "" : file };
}

/**
 * The flag the owner adds to `p2phands serve` so a provider on this computer obeys the switch.
 * @param file - the marker path from the runtime.
 * @returns e.g. `--presence-file "C:\\models\\.nexus-hands\\here.flag"`, or "" when the path is missing or unsafe to quote.
 */
export function providerFlag(file: string): string {
  // eslint-disable-next-line no-control-regex
  if (!file || file.length > MAX_PATH || /["`$\u0000-\u001f\u007f\u2028\u2029]/.test(file)) return "";
  return `--presence-file "${file}"`;
}

/** One plain line for the card's state. */
export function stateLine(p: HandsPresence): string {
  if (p.here === null) return "The switch could not be read.";
  return p.here
    ? "You are marked as here. A remote-hands provider that watches this switch refuses and stops remote tasks."
    : "You are marked as away. A remote-hands provider that watches this switch may accept tasks you allowed.";
}
