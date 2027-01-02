/**
 * File: claude-ui/src/bridge/mockSheets.ts
 * Purpose: browser-preview stand-in for `sheets.calc` (plan OMS-E8). It understands only the one demo sheet below
 *          (tokens / seconds), so the panel can be clicked through without the desktop app; the real calculator is the
 *          Rust crate nexus-sheet. It keeps the rule that matters to the person: calculated cells and formulas are
 *          refused.
 * Inputs/outputs: sheet text and one edit in, the described sheet out.
 * Security: preview only; no file or network access, and no expression is ever evaluated (CWE-94).
 */

import type { SheetCalc, SheetEdit } from "./sheets-types";

/** The demo project's sheet (made-up numbers). */
export const DEMO_SHEET = `// Decode speed of one model, three runs (demo numbers).
sheet Runs

Tokens  : Number tok
Seconds : Number s
Rate    : Number tok/s

| Run | Tokens | Seconds | Rate |
| --- | ------ | ------- | ---- |
| 1   | 256    | 12.8    | *    |
| 2   | 256    | 16      | *    |
| 3   | 256    | 10      | *    |

Rate := Tokens / Seconds
`;

const fail = (error: string): SheetCalc => ({ ok: false, error, code: "E_BAD_REQUEST" });
const COLUMNS = ["Run", "Tokens", "Seconds", "Rate"];
const isRow = (line: string) => /^\| (?!Run|-)/.test(line);
const cells = (line: string) => line.split("|").slice(1, -1).map((c) => c.trim());
const write = (row: string[]) => `| ${row.map((c, i) => c.padEnd([3, 6, 7, 4][i] ?? 0)).join(" | ")} |`;

/** Calculates the demo sheet, after one edit when given. */
export function mockSheetsCalc(text: string, edit?: SheetEdit): SheetCalc {
  let lines = text.split("\n");
  if (!lines.includes("Rate := Tokens / Seconds")) return fail("The browser preview calculates only its demo sheet. Use NEXUS Desktop.");
  if (edit) {
    const at = lines.flatMap((l, i) => (isRow(l) ? [i] : []));
    const line = at[edit.row];
    if (edit.sheet !== "Runs" || line === undefined) return fail("no such row");
    if (edit.action === "setCell") {
      const value = edit.value.trim();
      const column = COLUMNS.indexOf(edit.column);
      if (column < 0 || column === 3) return fail(`\`${edit.column}\` is calculated here, so it is read-only`);
      if (value.startsWith("=") || value === "*" || /[|\n]/.test(value)) return fail("write formulas in the file itself, not in a cell of the grid");
      lines[line] = write(cells(lines[line]!).map((c, i) => (i === column ? value : c)));
    } else if (edit.action === "addRow") lines = [...lines.slice(0, line + 1), write(["", "", "", "*"]), ...lines.slice(line + 1)];
    else if (at.length === 1) return fail("the last row of a table stays");
    else lines.splice(line, 1);
  }
  const reads = ["Runs.Tokens", "Runs.Seconds"];
  const diagnostics: Extract<SheetCalc, { ok: true }>["book"]["diagnostics"] = [];
  const rows = lines.flatMap((l, i) => {
    if (!isRow(l)) return [];
    const c = cells(l);
    const rate = Number(c[1]) / Number(c[2]);
    const good = !!c[1] && !!c[2] && Number.isFinite(rate);
    if (!good) diagnostics.push({ line: i + 1, col: 3, message: "`Rate` needs a number in Tokens and Seconds", help: null });
    return [{ line: i + 1, cells: c.map((t, k) => (k === 3 ? { text: t, kind: "calc" as const, value: good ? `${Number(rate.toFixed(4))} tok/s` : null, reads: [] } : { text: t, kind: "input" as const, value: t, reads: [] })) }];
  });
  const column = (name: string, type: "Number" | null, unit: string | null) => ({ name, type, unit, formula: null, line: null, reads: [] });
  return {
    ok: true,
    text: lines.join("\n"),
    book: {
      format: "nxs-book-v1",
      consts: [],
      sheets: [
        {
          name: "Runs",
          columns: [column("Run", null, null), column("Tokens", "Number", "tok"), column("Seconds", "Number", "s"), { name: "Rate", type: "Number", unit: "tok/s", formula: "Tokens / Seconds", line: lines.indexOf("Rate := Tokens / Seconds") + 1, reads }],
          rows,
          rowCount: rows.length,
        },
      ],
      diagnostics,
    },
  };
}
