/**
 * File: claude-ui/src/shared/approval-pages.ts
 * Purpose: Lays out the detail lines of a native confirmation dialog (plan section 4.3, PR 4c; DR-48, DR-52) so that everything
 *          that decides what runs is shown: long lines are wrapped instead of cut, and long requests are split into
 *          pages of 12 lines, with the allow button only on the last page. A request that would need more than 8
 *          pages is not shown at all; the shell refuses it, so nobody is asked to approve something they cannot
 *          read in full. claude-electron's approvals use this module; claude-rust mirrors it in
 *          `core/src/approvals.rs` (`layout_dialog_detail`), checked by the parity fixtures.
 * Inputs: detail lines built by the shell's describe module from a validated request (they quote values the
 *         window sent, such as tool names, settings and system instructions).
 * Outputs: the pages of cleaned, wrapped lines, or the number of lines when the request is too long to show.
 * Security:
 *  - Control characters, line and paragraph separators and bidirectional controls are replaced by a space, so a
 *    quoted value cannot add lines, display reversed or hide part of itself (CWE-451, CWE-117, Trojan Source).
 *  - Nothing is cut: a line longer than 300 characters continues on the next lines (indented by two spaces), and a
 *    request longer than one page continues on further pages, so the person sees every change before the allow
 *    button (CWE-451 UI misrepresentation of critical information, NIST AC-3 with informed consent).
 *  - At most 8 pages of 12 lines: a request cannot keep the person paging without end (CWE-400); the shell refuses
 *    a longer one instead of showing part of it (fail closed, CWE-636).
 *  - Lengths are counted in UTF-16 units, as JavaScript counts them, and a line is never split inside a surrogate
 *    pair, so the Rust twin gives the same answer and no character is broken.
 * Dependencies: none.
 */

/** Longest dialog line, in UTF-16 units. */
export const DIALOG_LINE_CHARS = 300;
/** Lines on one dialog page. */
export const DIALOG_PAGE_LINES = 12;
/** Most pages a confirmation may have; a longer request is refused. */
export const DIALOG_MAX_PAGES = 8;
/** Start of a wrapped line's continuation. */
const CONTINUATION = "  ";

/** The pages of a dialog, or the number of lines when they would not fit in `DIALOG_MAX_PAGES` pages. */
export type DialogLayout = { ok: true; pages: string[][] } | { ok: false; lines: number };

/**
 * Cleans one dialog line without shortening it.
 * @param text any text; @returns the text with every run of control, separator and bidi characters replaced by
 *        one space, then trimmed.
 * Security: see the file header (CWE-451, CWE-117).
 */
export function cleanDialogText(text: string): string {
  // SECURITY: the same character classes as the shells' quote(); written as escapes, so this file contains none.
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, " ").trim();
}

function isHigh(unit: number): boolean {
  return unit >= 0xd800 && unit <= 0xdbff;
}

function isLow(unit: number): boolean {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

/**
 * Wraps one cleaned line into pieces of at most `DIALOG_LINE_CHARS` UTF-16 units.
 * A piece ends at the last space that keeps it within the limit, when that space is in the second half of the
 * piece (the space itself is dropped); otherwise the line is cut at the limit, one unit earlier if the cut would
 * split a surrogate pair. Pieces after the first start with two spaces.
 */
export function wrapDialogLine(line: string): string[] {
  const out: string[] = [];
  let rest = line;
  let prefix = "";
  let width = DIALOG_LINE_CHARS;
  while (rest.length > width) {
    const space = rest.lastIndexOf(" ", width);
    if (space >= Math.floor(width / 2)) {
      out.push(prefix + rest.slice(0, space));
      rest = rest.slice(space + 1);
    } else {
      let cut = width;
      if (isLow(rest.charCodeAt(cut)) && isHigh(rest.charCodeAt(cut - 1))) cut--;
      out.push(prefix + rest.slice(0, cut));
      rest = rest.slice(cut);
    }
    prefix = CONTINUATION;
    width = DIALOG_LINE_CHARS - CONTINUATION.length;
  }
  out.push(prefix + rest);
  return out;
}

/**
 * Lays out a dialog's detail lines in pages.
 * @param detail the lines the shell built for the request (any number).
 * @returns `{ ok: true, pages }` with 1 to `DIALOG_MAX_PAGES` pages of at most `DIALOG_PAGE_LINES` lines (one
 *          empty page when there are no lines), or `{ ok: false, lines }` when the cleaned and wrapped lines need
 *          more pages; the shell then refuses the request without showing it.
 */
export function layoutDialogDetail(detail: readonly string[]): DialogLayout {
  const lines = detail.flatMap((l) => wrapDialogLine(cleanDialogText(l)));
  const pages: string[][] = [];
  for (let i = 0; i < lines.length; i += DIALOG_PAGE_LINES) pages.push(lines.slice(i, i + DIALOG_PAGE_LINES));
  if (pages.length === 0) pages.push([]);
  if (pages.length > DIALOG_MAX_PAGES) return { ok: false, lines: lines.length };
  return { ok: true, pages };
}

/** The page line of a dialog with more than one page ("Page 2 of 3"), or null for a single page. */
export function dialogPageLine(page: number, total: number): string | null {
  return total > 1 ? `Page ${page} of ${total}` : null;
}

/** The plain-English reason a shell gives when a request is too long to show in full. */
export function tooLongToShow(lines: number): string {
  return `This request is too long to show in full in a confirmation (${lines} lines; at most ${DIALOG_MAX_PAGES * DIALOG_PAGE_LINES} fit on ${DIALOG_MAX_PAGES} pages), so it was not done. Make the change in smaller parts.`;
}
