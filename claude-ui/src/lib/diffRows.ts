/**
 * File: claude-ui/src/lib/diffRows.ts
 * Purpose: SHP-6: splits a unified diff into rows with their line numbers, so that a note can name a line. Pure.
 * Inputs: the diff text of `workspace.diff` (the shell's, without counted context lines) or of git (with them).
 * Outputs: rows; a number is null where the diff does not say.
 * Security: the text is untrusted; it is only split, and capped at MAX_ROWS (CWE-400). It renders as React text (CWE-79).
 */

export interface DiffRow {
  kind: "add" | "del" | "same" | "other";
  /** The line without its mark. */
  text: string;
  /** Number in the new file, or in the old one for a removed line. */
  line: number | null;
}

/** Rows at most; a longer diff ends with a row that says so. */
export const MAX_ROWS = 4000;

export function diffRows(diff: string): DiffRow[] {
  const lines = diff.split("\n");
  if (lines.at(-1) === "") lines.pop();
  const rows: DiffRow[] = [];
  let oldNo: number | null = null;
  let newNo: number | null = null;
  for (let i = 0; i < lines.length; i++) {
    if (rows.length >= MAX_ROWS) {
      rows.push({ kind: "other", text: "…", line: null });
      break;
    }
    const l = lines[i]!;
    const m = /^@@ -(\d{1,9})(?:,(\d{1,9}))? \+(\d{1,9})(?:,(\d{1,9}))? @@/.exec(l);
    if (m) {
      // The shell counts only the changed lines, but prints up to three lines before them; git counts these too.
      let lead = 0;
      while (lines[i + 1 + lead]?.startsWith(" ")) lead++;
      let removed = 0;
      for (let k = i + 1 + lead; k < lines.length && !lines[k]!.startsWith("@@"); k++) if (lines[k]!.startsWith("-")) removed++;
      const shells = lead > 0 && Number(m[2] ?? 1) === removed;
      oldNo = Number(m[1]) - (shells ? lead : 0);
      newNo = Number(m[3]) - (shells ? lead : 0);
      rows.push({ kind: "other", text: l, line: null });
    } else if (oldNo === null || newNo === null) rows.push({ kind: "other", text: l, line: null });
    else if (l.startsWith("+")) rows.push({ kind: "add", text: l.slice(1), line: newNo++ });
    else if (l.startsWith("-")) rows.push({ kind: "del", text: l.slice(1), line: oldNo++ });
    else if (l.startsWith(" ") || l === "") {
      rows.push({ kind: "same", text: l.slice(1), line: newNo++ });
      oldNo++;
    } else rows.push({ kind: "other", text: l, line: null });
  }
  return rows;
}
